package web

import _ "embed"

// DefaultWidgetJS holds the embedded minified browser widget script
// (Shadow DOM isolation + pure-JS SHA-256 fallback + 3-protocol/PoW-v2 solver).
//
//go:embed wordyeah-challenge.min.js
var DefaultWidgetJS []byte
