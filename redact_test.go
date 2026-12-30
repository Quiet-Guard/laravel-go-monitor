package quietguard

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"reflect"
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

func TestAMessageLosesWhatItsAddressesAndOptionsName(t *testing.T) {
	r := &reporter{hidePaths: strings.NewReplacer()}
	reset := strings.Repeat("a1B2c", 9)
	for in, want := range map[string]string{
		"exec: curl --password=hunter2 failed":                                                "exec: curl --password=[scrubbed] failed",
		"exec: curl --token hunter2 failed":                                                   "exec: curl --token [scrubbed] failed",
		`exec: curl "--password=two words" -v`:                                                `exec: curl "--password=[scrubbed]" -v`,
		`exec: curl --password 'two words' -v`:                                                `exec: curl --password [scrubbed] -v`,
		"exec: psql --no-password --token hunter2":                                            "exec: psql --no-password --token [scrubbed]",
		"exec: x --verbose --to ann":                                                          "exec: x --verbose --to ann",
		`Get "https://a.test/reset/` + reset + `": EOF`:                                       `Get "https://a.test/reset/[scrubbed]": EOF`,
		"https://a.test/" + reset + "/" + reset + "?a=1":                                      "https://a.test/[scrubbed]/[scrubbed]?a=1",
		"https://" + reset + "/orders/42":                                                     "https://" + reset + "/orders/42",
		"commit " + reset:                                                                     "commit " + reset,
		"https://a.test/cb?next=%2Fr%3Ftoken%3Dabc%26x%3D1&y=2":                               "https://a.test/cb?next=%2Fr%3Ftoken%3D[scrubbed]%26x%3D1&y=2",
		"https://a.test/cb?next=%252Fr%253ftoken%253dabc%2526x%253D1&y":                       "https://a.test/cb?next=%252Fr%253ftoken%253d[scrubbed]%2526x%253D1&y",
		"https://a.test/cb?n=%3Ftoken%3Dab%2526cd%26x%3D1":                                    "https://a.test/cb?n=%3Ftoken%3D[scrubbed]%26x%3D1",
		"https://a.test/cb?token=ab%26cd&x=1":                                                 "https://a.test/cb?token=[scrubbed]&x=1",
		"https://a.test/reset-password/j5-_6NwFoOL8PIvPUbirug6kdGmL2T99ihr8uJp1KV2?email=x":   "https://a.test/reset-password/[scrubbed]?email=x",
		"https://a.test/r/d2f8ff1fda3e0365401881ff43949944bcc1e0b3e3f611ca353e669746900d0f?x": "https://a.test/r/[scrubbed]?x",
		"https://a.test/blog/how-to-install-laravel-on-ubuntu-24-04-step-by-step":             "https://a.test/blog/how-to-install-laravel-on-ubuntu-24-04-step-by-step",
		"https://a.test/x?n=%3Ftoken%3DAAA,https://b.test/?token=SEC%26RET":                   "https://a.test/x?n=%3Ftoken%3D[scrubbed]",
		"https://a.test/r?next=%2Fr%3Ftoken%3DAAA;token=SEC%26RET":                            "https://a.test/r?next=%2Fr%3Ftoken%3D[scrubbed]",
		"https://a.test/x?q=1&a%3Dtoken=SECRET":                                               "https://a.test/x?q=1&a%3Dtoken=[scrubbed]",
		"https://a.test/x?where%5Bname%3Dtoken%5D=SECRET":                                     "https://a.test/x?where%5Bname%3Dtoken%5D=[scrubbed]",
		"https://a.test/cb?next=%2Fr%3Fdownload%26hash%3DSECRET":                              "https://a.test/cb?next=%2Fr%3Fdownload%26hash%3D[scrubbed]",
		"https://a.test/cb?next=%2Fr%3F%26sig%3DSECRET":                                       "https://a.test/cb?next=%2Fr%3F%26sig%3D[scrubbed]",
		"https://a.test/cb?next=%2Fr%3Ftoken%3DAA%2526BB%26sig%3DSECRET":                      "https://a.test/cb?next=%2Fr%3Ftoken%3D[scrubbed]%26sig%3D[scrubbed]",
		"run \"curl --password=\\\"two words\\\" -v\": exit status 1":                         "run \"curl --password=[scrubbed] -v\": exit status 1",
		"run \"curl --password=hunter2\": exit status 1":                                      "run \"curl --password=[scrubbed]\": exit status 1",
		"sh -c 'mysqldump --password=hunter2': exit status 2":                                 "sh -c 'mysqldump --password=[scrubbed]': exit status 2",
		"run '--password=it'\\''s me' -v":                                                     "run '--password=[scrubbed]' -v",
		"run '--password=it'\"'\"'s me' -v":                                                   "run '--password=[scrubbed]' -v",
		"run --password 'it'\\''s me' -v":                                                     "run --password [scrubbed] -v",
		"[\"curl\",\"--password\",\"hunter2\"], x":                                            "[\"curl\",\"--password\",[scrubbed]], x",
		"run --password=two\\ words -v":                                                       "run --password=[scrubbed] -v",
		"curl --password 'it'\\'' SECRET me' -v":                                              "curl --password [scrubbed] -v",
		"curl --password 'it'\"'\"' SECRET me' -v":                                            "curl --password [scrubbed] -v",
		"curl --password='rock'\\'', SECRET' -v":                                              "curl --password=[scrubbed] -v",
		"run \"curl --password=\\\"Zq0w\\\\\\\")Zq2w\\\" -v\": exit":                          "run \"curl --password=[scrubbed] -v\": exit",
		"run \"curl --password 'Zq0w'\\\\'',Zq1w' -v\": exit":                                 "run \"curl --password [scrubbed] -v\": exit",
		"run \"curl '--password=it'\\\\''s me' -v\": exit":                                    "run \"curl '--password=[scrubbed]' -v\": exit",
		"run \"curl '--password=it'\\\"'\\\"'s me' -v\": exit":                                "run \"curl '--password=[scrubbed]' -v\": exit",
		"run --tokens=[\"a\",\"b\"] x":                                                        "run --tokens=[scrubbed] x",
		"curl --password=x7\"}kQ9 -v":                                                         "curl --password=[scrubbed]",
		"curl --password=ab',cd' -v":                                                          "curl --password=[scrubbed] -v",
		"sh -c 'x --password=ab': exit":                                                       "sh -c 'x --password=[scrubbed]': exit",
		"run --token=a\"b c\"d x":                                                             "run --token=[scrubbed] x",
		"https://a.test/reset/" + reset + "_SECRET.json;" + reset:                             "https://a.test/reset/[scrubbed];[scrubbed]",
		"https://a.test/cb?filter%5Btoken%5D=abc&x=1":                                         "https://a.test/cb?filter%5Btoken%5D=[scrubbed]&x=1",
	} {
		if got := r.clean(in, maxMessage); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestAFieldLosesWhatItsTextNames(t *testing.T) {
	r := &reporter{hidePaths: strings.NewReplacer()}
	for in, want := range map[any]any{
		"password: hunter2":                           "password: [scrubbed]",
		"user=1 password=hunter2 ok=1":                "user=1 password=[scrubbed] ok=1",
		"Authorization: Bearer hunter2\nHost: a.test": "Authorization: [scrubbed]\nHost: a.test",
		`body: {"password":"hunter2","id":1}`:         `body: {"password":[scrubbed],"id":1}`,
		`body: {"tokens":["a","b]"],"id":1}`:          `body: {"tokens":[scrubbed],"id":1}`,
		"{Password:hunter2 ID:1}":                     "{Password:[scrubbed] ID:1}",
		"[error] token=hunter2":                       "[error] token=[scrubbed]",
		"password=x&token=y&page=2":                   "password=[scrubbed]&token=[scrubbed]&page=2",
		"jwt_secret: -----BEGIN RSA PRIVATE KEY-----\nMIIEsecretkey\n-----END RSA PRIVATE KEY-----": "jwt_secret: [scrubbed]",
		"SECRET=-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretkey\n-----END RSA PRIVATE KEY----- ok":   "SECRET=[scrubbed] ok",
		"card_token: 4111 1111 1111 1111":            "card_token: [scrubbed]",
		"cookie_phone: 06 12 34 56 78":               "cookie_phone: [scrubbed]",
		"x token=postgres://u:pa,ss@db/x":            "x token=[scrubbed]",
		"cmd curl --password=two\\ words -v":         "cmd curl --password=[scrubbed] -v",
		"Cookie: jeanne@example.fr; session=SECRET":  "Cookie: [scrubbed]",
		"Set-Cookie: 0612345678=1; session=SECRET":   "Set-Cookie: [scrubbed]",
		"Authorization: AKIAIOSFODNN7EXAMPLE SECRET": "Authorization: [scrubbed]",
		"cookies: [\"a\", \"b\"], page: 2":           "cookies: [scrubbed], page: 2",
		"--token => abc, page":                       "--token => [scrubbed], page",
		"Cookie: filters[a]=1; session=SECRET":       "Cookie: [scrubbed]",
		"Cookie: a[b]; session=SECRET":               "Cookie: [scrubbed]",
		"Request { cookie: Some(\"a\"), page: 2 }":   "Request { cookie: [scrubbed], page: 2 }",
		"map[Cookie:[a=1; b=2] Host:[x]]":            "map[Cookie:[scrubbed] Host:[x]]",
		"HTTP_AUTHORIZATION: Token abc":              "HTTP_AUTHORIZATION: [scrubbed]",
		"X-Auth-Token: Token abc":                    "X-Auth-Token: [scrubbed]",
		"x user[password]=hunter2 y":                 "x user[password]=[scrubbed] y",
		"['password' => 'it\\'s me']":                "['password' => [scrubbed]]",
		"{\"env\":\"JWT_SECRET=-----BEGIN RSA PRIVATE KEY-----\\nMIIEsecretkey\\n-----END RSA PRIVATE KEY-----\",\"id\":1}": "{\"env\":\"JWT_SECRET=[scrubbed]\",\"id\":1}",
		8.0 / 9:                         8.0 / 9,
		int64(1767052800000000003):      int64(1767052800000000003), // passes Luhn, as one timestamp in ten does
		"the password was refused":      "the password was refused",
		int64(4111111111111111):         "[redacted:card]",
		uint64(4111111111111111):        "[redacted:card]",
		4111111111111111.0:              "[redacted:card]",
		json.Number("4111111111111111"): "[redacted:card]",
		int64(4111111111111112):         int64(4111111111111112),
		true:                            true,
	} {
		a := &attributes{r: r, into: map[string]any{}, left: maxFields}
		if a.set("v", in); a.into["v"] != want {
			t.Errorf("%v\n got %v\nwant %v", in, a.into["v"], want)
		}
	}
}

// A visitor writes what an application logs: each text must cost its length.
func TestMaskingByNameStaysLinear(t *testing.T) {
	r := &reporter{hidePaths: strings.NewReplacer()}
	for _, piece := range []string{"%3Ftoken%3D", "%3Fa%3D", "%26", "?a%3D%2526", "--token ", "--token '", "-a ", "token:", "token=(", "token{", "token=[\"", "https://a/", "https://", "%2525", "token\\\"", "%26token%3Da", "%3Ftoken%3D%26", "--token \\\"", "forwarded:for="} {
		text := strings.Repeat(piece, 64<<10/len(piece))
		start := time.Now()
		r.clean(maskNames(text), len(text))
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%q: %s", piece, took)
		}
	}
}

func TestTheArgumentsOfACommandLoseTheirSecrets(t *testing.T) {
	a := &attributes{r: &reporter{hidePaths: strings.NewReplacer()}, into: map[string]any{}, left: maxFields}
	a.add("args", slog.AnyValue([]string{"curl", "--no-token", "--password", "hunter2", "--token=abc d", "-v", "--secret", "x", "ok"}))
	want := map[string]any{
		"args.0": "curl", "args.1": "--no-token", "args.2": "--password", "args.3": "[scrubbed]",
		"args.4": "--token=[scrubbed]", "args.5": "-v", "args.6": "--secret", "args.7": "[scrubbed]", "args.8": "ok",
	}
	if !reflect.DeepEqual(a.into, want) {
		t.Errorf("got %v", a.into)
	}
}

func TestANumberAfterASecretOptionIsMasked(t *testing.T) {
	a := &attributes{r: &reporter{hidePaths: strings.NewReplacer()}, into: map[string]any{}, left: maxFields}
	a.add("args", slog.AnyValue([]any{"--token", 1234, 5678}))
	if a.into["args.1"] != scrubbed || a.into["args.2"] == scrubbed {
		t.Errorf("got %v", a.into)
	}
}
