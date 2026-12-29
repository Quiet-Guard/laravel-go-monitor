package quietguard

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/redact.json holds the cases of the PHP SDK's ValueRedactorTest with
// what the PHP SDK answers. REDACT_CORPUS names another file of the same form.
func TestMasksWhatThePHPSDKMasks(t *testing.T) {
	file := "testdata/redact.json"
	if other := os.Getenv("REDACT_CORPUS"); other != "" {
		file = other
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// No whole key in the file: the push protection of GitHub refuses even an invented one.
	raw = bytes.ReplaceAll(raw, []byte("{24}"), []byte(strings.Repeat("a1B2", 6)))
	var rows []struct{ In, All, Credentials string }
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) < 100 {
		t.Fatalf("only %d cases", len(rows))
	}
	wrong := 0
	for _, row := range rows {
		if got := redact(row.In, true); got != row.All {
			t.Errorf("redact(%q)\n got %q\nwant %q", row.In, got, row.All)
			wrong++
		}
		if got := redact(row.In, false); got != row.Credentials {
			t.Errorf("credentials of %q\n got %q\nwant %q", row.In, got, row.Credentials)
			wrong++
		}
		if wrong > 20 {
			t.FailNow()
		}
	}
}

func TestMasksInTimeThatGrowsWithTheText(t *testing.T) {
	for _, piece := range []string{"redis://u:aa@!", "1 ", "%41/", "a@", "ghp_", "xghp_0123456789abcdefghij", "FR76 ", "-----BEGIN PRIVATE KEY-----", "%2540", "://:"} {
		started := time.Now()
		(&reporter{hidePaths: strings.NewReplacer()}).clean(strings.Repeat(piece, 200_000), maxMessage)
		took := time.Since(started)
		t.Logf("%q: %s", piece, took)
		if took > 500*time.Millisecond {
			t.Errorf("%q repeated took %s", piece, took)
		}
	}
}

func TestSensitiveNames(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "user_password": true, "PASSWORD_CONFIRMATION": true, "customer.token": true,
		"api_key": true, "apiKey": true, "X-API-KEY": true, "x-apikey": true, "php-auth-pw": true, "Authorization": true,
		"X-Forwarded-For": true, "order": false, "author": false, "key": false, "feedback": false, "content_hash": false,
	} {
		if got := sensitive(name); got != want {
			t.Errorf("sensitive(%q) = %t", name, got)
		}
	}
}

func TestMasksTheParametersOfAnAddressByName(t *testing.T) {
	in := `Get "https://api.test/v1/orders?page=2&api_key=abc123&sig=zz": dial tcp: refused`
	want := `Get "https://api.test/v1/orders?page=2&api_key=[scrubbed]&sig=[scrubbed]": dial tcp: refused`
	r := &reporter{hidePaths: strings.NewReplacer()}
	if got := r.clean(in, maxMessage); got != want {
		t.Errorf("got %q", got)
	}
}

func TestCutsOnACharacter(t *testing.T) {
	if got := cut("aéé", 4); got != "aé" {
		t.Errorf("got %q", got)
	}
	if got := cut("a\xffb", 10); got != "a\uFFFDb" {
		t.Errorf("got %q", got)
	}
}

func TestAHostileAddressIsReadOnce(t *testing.T) {
	started := time.Now()
	for _, piece := range []string{"?a=", "?a=b&", ";token=", "?token=&", "?a=?token=x&"} {
		scrubQuery("https://a.test/" + strings.Repeat(piece, 64<<10/len(piece)))
	}
	redact(strings.Repeat("a@b.fr%25", 30_000), true)
	if took := time.Since(started); took > 6*time.Second { // some 150 ms, 3 s with the race detector, and minutes when each value is read again
		t.Errorf("took %s", took)
	}
	if got := scrubQuery("/?token=&page=1&token=x"); got != "/?token=&page=1&token=[scrubbed]" {
		t.Error(got)
	}
}
