//go:build linux && !android

package desktop

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestLocalSOCKSProfileDoesNotEnterAmbientDesktopMode(t *testing.T) {
	raw := []byte(`{"protocol":"local-socks","dns1":"1.1.1.1","sing_box_routing":{"version":2,"default":"vpn","rules":[]},"local_socks":{"port":10820,"username":"u","password":"p"}}`)
	if _, err := ProfileSession(raw); err == nil {
		t.Fatal("proxy accepted without explicit owned host mode")
	}
	config, err := ProfileLocalSOCKS(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Compile(); err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	json.Unmarshal(raw, &value)
	for _, field := range []string{"awg_config_data", "wireguard_config_data"} {
		value[field] = map[string]any{}
		changed, _ := json.Marshal(value)
		if _, err := ProfileLocalSOCKS(changed); err == nil {
			t.Fatal("ambiguous transport accepted")
		}
		delete(value, field)
	}
	if _, err := SnapshotServiceOwnedProxy(os.Getpid(), 10820); err == nil {
		t.Fatal("profile-selected ambient process accepted")
	}
}

func TestLocalSOCKSParentListenerOwnershipAndClosure(t *testing.T) {
	if portText := os.Getenv("AMNEZIA_TEST_PARENT_PROXY_PORT"); portText != "" {
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		owner, err := SnapshotServiceOwnedProxy(os.Getppid(), uint16(port))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("owned-listener-ready")
		bufio.NewReader(os.Stdin).ReadString('\n')
		if owner.check() == nil {
			t.Fatal("closed parent listener remained owned")
		}
		return
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	child := exec.Command(os.Args[0], "-test.run=^TestLocalSOCKSParentListenerOwnershipAndClosure$")
	child.Env = append(os.Environ(), "AMNEZIA_TEST_PARENT_PROXY_PORT="+strconv.Itoa(port))
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "owned-listener-ready") {
		t.Fatal("helper failed to bind actual service-parent listener")
	}
	listener.Close()
	replacement, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	fmt.Fprintln(input, "closed")
	input.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
}
