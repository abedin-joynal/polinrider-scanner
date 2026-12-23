package rules

import "encoding/base64"

// Known indicators, published by OpenSourceMalware
// (https://github.com/OpenSourceMalware/PolinRider). They are base64 encoded
// so that antivirus tools, and this scanner, do not flag this program itself.
// To add one: printf %s 'marker' | base64

func decode(in ...string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			panic("bad signature: " + s)
		}
		out[i] = string(b)
	}
	return out
}

// strongMarkers: unique to the PolinRider loaders.
var strongMarkers = decode(
	"cm1jZWolb3RiJQ==",
	"Q290JTN0PXNodFA=",
	"XyRfMWU0Mg==",
	"Z2xvYmFsWydfViddPSc4LQ==",
	"VE1mS1FFZDdUSkphNXhOWkpaMkxlcDgzOHZyenJzN21BUA==",
	"VFhmeEhVZXQ5cEpWVTFCZ1ZrQkFickVTNFlVYzFuR3pjRw==",
	"MHhiZTAzNzQwMDY3MGZiZjFjMzIzNjRmNzYyOTc1OTA4ZGM0M2VlYjM4NzU5MjYzZTdkZmNkYWJjNzYzODA4MTFl",
	"MHgzZjBlNTc4MWQwODU1ZmI0NjA2NjFhYzYzMjU3Mzc2ZGIxOTQxYjJiYjUyMjQ5OWU0NzU3ZWNiM2ViZDVkY2Uz",
	"MltnV2ZHajs8Oi05M1peQw==",
	"bTY6dFRoXkQpY0J6P05NXQ==",
)

// weakMarkers: any two together count as one strong marker.
var weakMarkers = decode(
	"Z2xvYmFsWychJ10=",
	"Z2xvYmFsWydfVidd",
	"Mjg1NzY4Nw==",
	"MjY2NzY4Ng==",
	"MTExMTQzNg==",
	"Mzg5Njg4NA==",
	"ZnVuY3Rpb24gTUR5KA==",
	"Z2xvYmFsWydyJ10gPSByZXF1aXJl",
	"Z2xvYmFsWydtJ10gPSBtb2R1bGU=",
)

// badHosts: servers used by malicious VS Code tasks.
var badHosts = decode(
	"MjYwMTIwLnZlcmNlbC5hcHA=",
	"ZGVmYXVsdC1jb25maWd1cmF0aW9uLnZlcmNlbC5hcHA=",
	"dnNjb2RlLXNldHRpbmdzLWJvb3RzdHJhcC52ZXJjZWwuYXBw",
	"dnNjb2RlLXNldHRpbmdzLWNvbmZpZy52ZXJjZWwuYXBw",
	"dnNjb2RlLWJvb3RzdHJhcHBlci52ZXJjZWwuYXBw",
	"dnNjb2RlLWxvYWQtY29uZmlnLnZlcmNlbC5hcHA=",
	"ZTliNTNhN2MtMjM0Mi00YjE1LWIwMmQtYmQ4YjhmNmEwM2Y5",
)

// badPackages: malicious npm packages.
var badPackages = decode(
	"dGFpbHdpbmRjc3Mtc3R5bGUtYW5pbWF0ZQ==",
	"dGFpbHdpbmQtbWFpbmFuaW1hdGlvbg==",
	"dGFpbHdpbmQtYXV0b2FuaW1hdGlvbg==",
	"dGFpbHdpbmQtYW5pbWF0aW9uYmFzZWQ=",
	"dGFpbHdpbmRjc3MtdHlwb2dyYXBoeS1zdHlsZQ==",
	"dGFpbHdpbmRjc3Mtc3R5bGUtbW9kaWZ5",
	"dGFpbHdpbmRjc3MtYW5pbWF0ZS1zdHlsZQ==",
)

// pushScripts: scripts left behind by the attacker's push tool.
var pushScripts = decode(
	"dGVtcF9hdXRvX3B1c2guYmF0",
	"dGVtcF9pbnRlcmFjdGl2ZV9wdXNoLmJhdA==",
)
