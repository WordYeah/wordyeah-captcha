package web

import _ "embed"

// DefaultWidgetJS holds the embedded browser widget script.
// Lane 2 frontend builds can replace web/wordyeah-challenge.js directly.
//
//go:embed wordyeah-challenge.js
var DefaultWidgetJS []byte
