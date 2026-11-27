#!/usr/bin/env python3
"""Merge Qt-extracted two-hop messages without rewriting existing translations."""
import argparse
from collections import Counter
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def key(message):
    return (message.findtext("source"), message.findtext("comment"), message.get("numerus"))


def messages(root):
    return {(context.findtext("name"), key(message)): message
            for context in root.findall("context") for message in context.findall("message")}


def merge(text, extracted):
    original = messages(ET.fromstring(text))
    for context in extracted.findall("context"):
        name = context.findtext("name")
        missing = [m for m in context.findall("message") if (name, key(m)) not in original]
        if not missing:
            continue
        additions = "".join("    " + ET.tostring(m, encoding="unicode").strip() + "\n" for m in missing)
        pattern = r"(<context>\s*<name>" + re.escape(name) + r"</name>)(.*?)(</context>)"
        match = re.search(pattern, text, re.S)
        if match:
            text = text[:match.end(2)] + additions + text[match.end(2):]
        else:
            block = "<context>\n    <name>" + name + "</name>\n" + additions + "</context>\n"
            text = text.replace("</TS>", block + "</TS>")
    updated = messages(ET.fromstring(text))
    for identity, message in original.items():
        assert ET.tostring(message).strip() == ET.tostring(updated[identity]).strip(), "existing_translation_changed"
    return text


def audit(text, extracted):
    catalog = messages(ET.fromstring(text))
    missing = unfinished = 0
    for identity in messages(extracted):
        message = catalog.get(identity)
        if message is None:
            missing += 1
            continue
        translation = message.find("translation")
        if translation is None or translation.get("type") in ("unfinished", "vanished", "obsolete") \
                or not "".join(translation.itertext()).strip():
            unfinished += 1
            continue
        source_tokens = Counter(re.findall(r"%(?:L?\d+|n)", identity[1][0]))
        forms = translation.findall("numerusform") or [translation]
        for form in forms:
            assert Counter(re.findall(r"%(?:L?\d+|n)", "".join(form.itertext()))) == source_tokens, \
                "translation_placeholders_changed"
    return missing, unfinished


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("extracted", type=Path)
    parser.add_argument("--merge", action="store_true")
    parser.add_argument("--require-translated", action="store_true")
    parser.add_argument("--catalog-dir", type=Path, default=Path("client/translations"))
    args = parser.parse_args()
    extracted = ET.parse(args.extracted).getroot()
    for context in extracted.findall("context"):
        if context.findtext("name") == "PageSettingsServerData":
            for message in list(context.findall("message")):
                if message.findtext("source") not in (
                    "Manage two-hop pair", "Both nodes, entry users, private profiles and safe ordered removal"
                ):
                    context.remove(message)
    failed = False
    paths = sorted(args.catalog_dir.glob("*.ts"))
    if not paths:
        raise SystemExit("no_translation_catalogs")
    for path in paths:
        text = path.read_text()
        if args.merge:
            text = merge(text, extracted)
            path.write_text(text)
        missing, unfinished = audit(text, extracted)
        print(f"{path.name}: missing={missing} untranslated={unfinished}")
        failed |= missing > 0 or (args.require_translated and unfinished > 0)
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
