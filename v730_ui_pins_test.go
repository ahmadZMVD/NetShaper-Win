package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// Reviewed v7.3.0 asset hashes shared by the three preservation tests.
const v730AssetSHA256 = `{
  "webview2_windows.go": "6b8c2c971dd19f88d99ead63ffb094b81fe795c2eb213f4e77cb201e185cf8e9",
  "ui_assets.go": "cc9e52b3f8529a847c5359393111143435e88e4becabc750c6e58e14bab5e4bf",
  "ui_unix.go": "9fc38e23145b41034dc07679601f94e08015684d83e961bb7e97162d28fd4d0e",
  "ui_windows.go": "6ea98d1756f55e2e340f19bd07808c8c26acddddefd176efbc7002cfa1a0502b",
  "ui_assets/index.html": "fcf4c991610fd4730ca8e63df0c51b2f1b412f329db08b04e659816fb70bb4c5",
  "ui_assets/tokens.css": "20ee85d272b6537595b4b5e244b13fb14cd2eeab0e0e361dd199061cdebdad5c",
  "ui_assets/app.js": "40f985fbe97f19a3d394eed6cd0ea7885505512e349ef26825cf467c3ac9209c",
  "ui_assets/boot.js": "19afd4bac56de0a05696206c2e2f2cfbebe995c1a914f97c01dd400e78d05510",
  "ui_assets/bridge.js": "763cb7868d8122f94a8ce562617d824f0abd9af25c28de4f7da6556624b375a2",
  "ui_assets/components/sheet.js": "16f67a505caaeb8bcb2376fec4035549aaa88822d857f19a9c2b25a310ebfa2e",
  "ui_assets/tabs/account.js": "90f857d8a29a1e8f23bd527a07a8cc6fa8802cf35f3dcab2f97c87b0ddf866ae",
  "ui_assets/tabs/help.js": "0a155e2abf3f4066f104d85bbf1134da19268e56707579a314dd21e64c282e7f",
  "ui_assets/tabs/terminal.js": "d6274bd901b7e8122846b36b16dc40bb8b331542f11776ea4c03be9e36b7baa5",
  "assets/netshaper.ico": "8099a3156464be9f44f07112ca827eb84a3cad19d598e7221f3ca8f61c443e83",
  "resource_windows_amd64.syso": "edd3b1c89511020b4f03c11d56e2f86fd6e14cf1b3aeaf911624abc9087db9c0",
  "ui_assets/tabs/home.js": "6762b4a1cd9f1c501638148167b8ed685bdb00730bfcb61da315358ccdad74ac",
  "ui_assets/shell.css": "1b40eadab2fd790bf4e52f92470195d6e5644f6b12cb4120019044d879301aa0"
}`

func TestV730_UI_HomeAndShellPins(t *testing.T) {
	var pins map[string]string
	if e := json.Unmarshal([]byte(v730AssetSHA256), &pins); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"ui_assets/tabs/home.js", "ui_assets/shell.css"} {
		raw, e := os.ReadFile(name)
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != pins[name] {
			t.Fatalf("asset pin for %s", name)
		}
	}
}
