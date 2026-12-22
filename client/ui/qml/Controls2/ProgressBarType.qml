import QtQuick
import QtQuick.Controls

import Style 1.0

ProgressBar {
    id: root

    implicitHeight: 4

    // Custom contentItem replaces the style's own indeterminate animation,
    // so drive the sweep here: a third-width chunk travels across the track.
    property real sweepPosition: 0
    // The fill color: the default accent everywhere, statusDestructive for
    // a failed stage (the error text itself lives in the page's bottom
    // notification - never duplicated under the bar).
    property color barColor: AmneziaStyle.color.accentLight
    NumberAnimation on sweepPosition {
        from: 0
        to: 1
        duration: 1200
        loops: Animation.Infinite
        running: root.indeterminate && root.visible
    }

    background: Rectangle {
        implicitHeight: 4

        radius: 2
        color: AmneziaStyle.color.bgPanel
    }

    contentItem: Item {
        implicitHeight: 4
        clip: true

        Rectangle {
            width: root.indeterminate ? parent.width / 3
                                      : root.visualPosition * parent.width
            x: root.indeterminate ? (parent.width / 3 + parent.width) * root.sweepPosition - parent.width / 3
                                  : 0
            height: parent.height

            radius: 2
            color: root.barColor
        }
    }
}
