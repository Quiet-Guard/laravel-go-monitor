package quietguard

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The masking of the PHP SDK, by the shape of a value (ValueRedactor) and by
// the name of a field (Scrubber), so the same text comes out the same from
// every SDK. Go's regexp has no lookaround: the neighbours that a shape
// excludes are part of its pattern, around the one group that is masked.

const (
	scrubbed    = "[scrubbed]"
	unscannable = "[redacted:unscannable]"
	truncated   = "… [truncated]"
	maxDecoding = 3
)

type shape struct {
	name    string
	needles []string // one of them is in every match
	pattern *regexp.Regexp
	confirm func(match string) bool
}

var credentials = []shape{
	{"jwt", []string{"eyJ"}, regexp.MustCompile(`[^A-Za-z0-9_\-](eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)`), isJWT},
	{"stripe", []string{"_live_", "_test_", "whsec_"}, regexp.MustCompile(`[^A-Za-z0-9_]((?:(?:sk|rk)_(?:live|test)|whsec)_[A-Za-z0-9]{8,})`), nil},
	{"aws", []string{"AKIA", "ASIA"}, regexp.MustCompile(`[^A-Za-z0-9/+]((?:AKIA|ASIA)[A-Z0-9]{16})(?:[^A-Za-z0-9]|$)`), nil},
	awsSecret,
	{"github", []string{"gh", "github_pat_"}, regexp.MustCompile(`[^A-Za-z0-9_](gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`), nil},
	{"gitlab", []string{"gl"}, regexp.MustCompile(`[^A-Za-z0-9_](gl(?:pat|rt|dt|oas|ptt|ffct|imt|agent|cbt|soat)-[A-Za-z0-9_\-]{20,})`), nil},
	{"slack", []string{"hooks.slack.com"}, regexp.MustCompile(`https:(?:\\?/){2}hooks\.slack\.com\\?/services\\?/([A-Za-z0-9]+\\?/[A-Za-z0-9]+\\?/[A-Za-z0-9]+)`), nil},
	{"slack", []string{"xox", "xapp-"}, regexp.MustCompile(`[^A-Za-z0-9_]((?:xox[abeprs]|xapp)-[A-Za-z0-9\-]{10,})`), nil},
	{"app_key", []string{"base64:"}, regexp.MustCompile(`[^A-Za-z0-9+/](base64:(?:[A-Za-z0-9+]|\\?/){43}=)(?:[^A-Za-z0-9+/=]|$)`), nil},
	{"project_key", []string{"lm_"}, regexp.MustCompile(`[^A-Za-z0-9_](lm_[A-Za-z0-9]{40})(?:[^A-Za-z0-9]|$)`), nil},
	{"aws_presigned", []string{"x-amz-signature"}, regexp.MustCompile(`(?i)[^A-Z0-9]X-Amz-Signature=([0-9A-F]{64})(?:[^0-9A-F]|$)`), nil},
}

// awsSecret has no prefix of its own: it is what follows its key's identifier,
// already masked, or its name, within eighty characters.
var awsSecret = shape{"aws_secret", []string{"[redacted:aws]", "aws_secret"}, regexp.MustCompile(
	`(?i)(?:\[redacted:aws\]|(?:\[redacted:aws\]|aws_secret(?:_access)?_key)[^\n]{0,79}?[^A-Z0-9/+\n])([A-Z0-9/+]{40})(?:[^A-Z0-9/+=]|$)`), nil}

// personal shapes come after the credentials, whose digits they would bite
// into. The card, read between nir and phone, isn't a single pattern.
var (
	personal = []shape{
		{"email", []string{"@"}, regexp.MustCompile(`([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})`), nil},
		{"iban", nil, regexp.MustCompile(`[^A-Za-z0-9]([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?:[^A-Za-z0-9]|$)`), isIBAN},
		{"nir", nil, regexp.MustCompile(`(?i)[^0-9]([12][0-9]{2}(?:0[1-9]|1[0-2]|[2-9][0-9])(?:[0-9]{2}|2[AB])[0-9]{8})(?:[^0-9]|$)`), isNIR},
	}
	phone = shape{"phone", []string{"0", "+"}, regexp.MustCompile(`[^0-9+]((?:\+33[ .\-]?|0)[1-9](?:[ .\-]?[0-9]{2}){4})(?:[^0-9]|$)`), nil}
)

var (
	keyBegin   = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	keyEnd     = regexp.MustCompile(`^-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	escape     = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	digitRun   = regexp.MustCompile(`[0-9]+(?:[ \-][0-9]+)*`)
	digitGroup = regexp.MustCompile(`[0-9]+`)
	parameter  = regexp.MustCompile(`[?&#;]([A-Za-z0-9_.\-\[\]%]{1,64})=`)
)

// clean returns s as it may leave the machine: masked, without the paths of
// the machine, in valid UTF-8, and cut to limit bytes.
func (r *reporter) clean(s string, limit int) (out string) {
	defer func() {
		if recover() != nil {
			out = unscannable
		}
	}()
	s = r.hidePaths.Replace(shorten(s, limit+slack))

	return cut(scrubQuery(redact(s, true)), limit)
}

// cut returns the start of s, at most limit bytes that end on a whole
// character.
func cut(s string, limit int) string {
	if len(s) > limit {
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		s = s[:limit]
	}

	return strings.ToValidUTF8(s, "\uFFFD")
}

// numbers are the last words of a text when they may be the start of a card, a
// phone number, or an IBAN written in groups.
var numbers = regexp.MustCompile(`(?:^|[^A-Z0-9+.\-])((?:[A-Z0-9+.\-]{1,20}[ \t\r\n]){1,10})$`)

// slack is what is read of a text over what is kept, since masks shorten it, and
// how far back shorten looks for a blank.
const slack = 1024

// shorten cuts a text that is still to be masked, before the word the cut falls
// in: half a secret no longer has the shape that masks it. Compact JSON has no
// blank for long, and is cut after a quote, which no such secret holds.
func shorten(s string, limit int) string {
	if len(s) <= limit {
		return cut(s, limit)
	}
	s = cut(s, max(0, limit-len(truncated)))
	end := strings.LastIndexAny(s, " \t\r\n") + 1
	last := max(0, end-250)
	if m := numbers.FindStringSubmatchIndex(s[last:end]); m != nil {
		// With the start of its word, as in card:4111.
		end = strings.LastIndexAny(s[:last+m[2]], " \t\r\n") + 1
	}
	if len(s)-end > slack {
		end = max(end, strings.LastIndexByte(s, '"')+1)
	}

	return s[:end] + truncated
}

// text is a string under masking. origin holds, for each byte, where it comes
// from in the text it was decoded from, or -1 for a byte of a mask.
type text struct {
	s      string
	origin []int
}

type span struct {
	start, end int
	mask       string
}

func (t *text) replace(spans []span) {
	if len(spans) == 0 {
		return
	}
	var out strings.Builder
	var origin []int
	at := 0
	for _, s := range append(spans, span{len(t.s), len(t.s), ""}) {
		out.WriteString(t.s[at:s.start])
		out.WriteString(s.mask)
		if t.origin != nil {
			origin = append(origin, t.origin[at:s.start]...)
			for range len(s.mask) {
				origin = append(origin, -1)
			}
		}
		at = s.end
	}
	t.s, t.origin = out.String(), origin
}

// redact masks every shape in s, the personal ones when people is true.
func redact(s string, people bool) string {
	t := &text{s: s}
	t.redact(people, 0, "")

	return t.s
}

func (t *text) redact(people bool, depth int, parent string) {
	t.replace(privateKeys(t.s))
	for _, s := range credentials {
		t.replace(s.find(t.s))
	}
	t.replace(urlPasswords(t.s, depth, parent))
	if depth < maxDecoding {
		t.redactDecoded(people, depth)
	}
	if people && strings.ContainsAny(t.s, "@0123456789") {
		for _, s := range personal {
			t.replace(s.find(t.s))
		}
		t.replace(cards(t.s))
		t.replace(phone.find(t.s))
	}
	// The masks have brought closer what follows the identifier.
	t.replace(awsSecret.find(t.s))
}

func mask(name string) string { return "[redacted:" + name + "]" }

func (s shape) find(in string) (spans []span) {
	text := in
	if strings.HasPrefix(s.pattern.String(), "(?i)") {
		text = strings.ToLower(in)
	}
	if s.needles != nil && !slices.ContainsFunc(s.needles, func(n string) bool { return strings.Contains(text, n) }) {
		return nil
	}
	// The space stands for the start of the text, and each search starts on the
	// last byte of the previous match, which is then the neighbour.
	in = " " + in
	for at := 0; at < len(in); {
		m := s.pattern.FindStringSubmatchIndex(in[at:])
		if m == nil {
			break
		}
		start, end := at+m[2], at+m[3]
		if s.confirm == nil || s.confirm(in[start:end]) {
			spans = append(spans, span{start - 1, end - 1, mask(s.name)})
		}
		if at = end - 1; m[0] == m[2] {
			at = end // a shape without a neighbour
		}
	}

	return spans
}

// privateKeys finds each key block, to the end of the text when its end is
// missing: the text was cut in the key.
func privateKeys(in string) (spans []span) {
	for at := 0; ; {
		m := keyBegin.FindStringIndex(in[at:])
		if m == nil {
			return spans
		}
		start, end := at+m[0], len(in)
		if closing := strings.Index(in[at+m[1]:], "-----END "); closing >= 0 {
			end = at + m[1] + closing
			end += len(keyEnd.FindString(in[end:]))
		}
		spans = append(spans, span{start, end, mask("private_key")})
		at = end
	}
}

// redactDecoded reads the text with its %XX decoded, as an address is written,
// and masks in the text the values it finds. The other bytes stay as written.
func (t *text) redactDecoded(people bool, depth int) {
	escapes := escape.FindAllStringIndex(t.s, -1)
	// An escaped letter or digit hides no separator.
	if !slices.ContainsFunc(escapes, func(m []int) bool { return !alphanumeric(unhex(t.s[m[0]+1 : m[1]])) }) {
		return
	}

	decoded := make([]byte, 0, len(t.s))
	from := make([]int, 0, len(t.s)+1) // where each decoded byte is written
	at := 0
	for _, m := range append(escapes, []int{len(t.s), len(t.s)}) {
		for ; at < m[0]; at++ {
			decoded, from = append(decoded, t.s[at]), append(from, at)
		}
		if m[1] > m[0] {
			b := unhex(t.s[m[0]+1 : m[1]])
			if b == '&' {
				b = 0 // part of a value, where a written & separates two
			}
			decoded, from = append(decoded, b), append(from, at)
			at = m[1]
		}
	}
	from = append(from, len(t.s))

	inner := &text{s: string(decoded), origin: make([]int, len(decoded))}
	for i := range inner.origin {
		inner.origin[i] = i
	}
	inner.redact(people, depth+1, t.s)

	var spans []span
	expected, inserted := 0, []byte(nil)
	for i, o := range append(inner.origin, len(decoded)) {
		if o == -1 {
			inserted = append(inserted, inner.s[i])

			continue
		}
		if len(inserted) > 0 || o != expected {
			spans = append(spans, span{from[expected], from[o], string(inserted)})
			inserted = nil
		}
		expected = o + 1
	}
	t.replace(spans)
}

func unhex(digits string) byte {
	b, _ := hex.DecodeString(digits)

	return b[0]
}

func alphanumeric(b byte) bool {
	return b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'z'
}

var (
	urlUser  = regexp.MustCompile(`^:(?:\\?/){2}(?:\[redacted:[a-z_]+\]|[^\s/:"'\\]{0,256}):`)
	urlHost  = regexp.MustCompile(`^([A-Za-z0-9._\-\[\]]{1,253}(?::[0-9]{1,5})?)(?:[\s/?#&"'),;>` + "`" + `\x00]|%[0-9A-Fa-f]{2}|\.(?:\s|$)|\\/|$)`)
	urlPort  = regexp.MustCompile(`^[0-9]+/`)
	leadMask = regexp.MustCompile(`^\[redacted:[^\]\[\n]*\]`)
	urlPair  = regexp.MustCompile(`&[^\s&=@/]*=`)
)

// urlPasswords finds the password of each scheme://user:password@host. The
// password runs to the last @ that a host follows, since it may hold one.
// ValueRedactor::applyUrlPassword explains each case.
func urlPasswords(in string, depth int, parent string) (spans []span) {
	read := 0 // an address starts after the previous one
	for at := 0; at < len(in); {
		colon := strings.IndexByte(in[at:], ':')
		if colon < 0 {
			break
		}
		colon += at
		at = colon + 1
		start, ok := schemeStart(in, colon)
		if !ok || start < read {
			continue
		}
		user := urlUser.FindString(in[colon:])
		if user == "" {
			continue
		}
		password := colon + len(user)
		end, host := passwordEnd(in, password)
		if end < 0 {
			continue
		}

		// The address ends on a & that an @ still follows: in doubt, the
		// password runs to it.
		if after := end + 1 + host; after < len(in) && in[after] == '&' {
			rest := in[after:]
			if blank := strings.IndexAny(rest, " \t\n\r\"'?\\"); blank >= 0 {
				rest = rest[:blank]
			}
			if last := strings.LastIndexByte(rest, '@'); last >= 0 {
				end = after + last
			}
		}

		value := in[password:end]
		lead := leadMask.FindString(value)
		if lead != "" && len(lead) < len(value) {
			// A token already masked, whose password ran on into the next address.
			at = password + len(lead)
			read = at

			continue
		}
		if depth > 0 && lead == "" {
			if pair := urlPair.FindStringIndex(value); pair != nil {
				head := in[start : password+pair[0]]
				if !strings.Contains(parent, head) {
					if found := urlPasswords(head, depth, parent); len(found) > 0 {
						for _, s := range found {
							spans = append(spans, span{start + s.start, start + s.end, s.mask})
						}
						at = start + len(head)
						read = at

						continue
					}
				}
			}
		}
		if lead == "" {
			spans = append(spans, span{password, end, mask("password")})
		}
		at = end + 1
		read = at
	}

	return spans
}

// schemeStart returns where the scheme that ends at colon starts.
func schemeStart(in string, colon int) (int, bool) {
	start := colon
	for start > 0 && colon-start <= 32 && (alphanumeric(in[start-1]) || strings.IndexByte("+.-", in[start-1]) >= 0) {
		start--
	}
	size := colon - start

	return start, size > 0 && size <= 32 && in[start]|0x20 >= 'a' && in[start]|0x20 <= 'z'
}

// passwordEnd returns the @ that ends the password starting at start, or -1,
// and the length of the host after it.
func passwordEnd(in string, start int) (end, host int) {
	stops := " \t\n\r\f\v\"'?\\"
	if urlPort.MatchString(in[start:]) {
		stops += "/" // a port and a path, not a password with a slash
	}
	limit := min(len(in), start+257)
	if stop := strings.IndexAny(in[start:limit], stops); stop >= 0 {
		limit = start + stop
	}
	for end = limit; end > start+1; {
		end = start + strings.LastIndexByte(in[start:end], '@')
		if end <= start {
			break
		}
		if m := urlHost.FindStringSubmatchIndex(in[end+1:]); m != nil {
			return end, m[3]
		}
	}

	return -1, 0
}

// cards finds the card numbers in each run of digit groups: the whole run, or
// the groups in it that are laid out as a card. Luhn accepts one sequence in
// ten, so any other span of groups is left alone.
func cards(in string) (spans []span) {
	for _, run := range digitRun.FindAllStringIndex(in, -1) {
		digits := onlyDigits(in[run[0]:run[1]])
		if len(digits) < 13 {
			continue
		}
		if luhn(digits) {
			spans = append(spans, span{run[0], run[1], mask("card")})

			continue
		}
		groups := digitGroup.FindAllStringIndex(in[run[0]:run[1]], -1)
		for from := 0; from < len(groups); from++ {
			if first := groups[from][1] - groups[from][0]; first != 4 && (first < 13 || first > 19) {
				continue
			}
			digits, sizes, best := "", []int{}, -1
			for to := from; to < len(groups) && len(digits)+groups[to][1]-groups[to][0] <= 19; to++ {
				digits += in[run[0]+groups[to][0] : run[0]+groups[to][1]]
				sizes = append(sizes, groups[to][1]-groups[to][0])
				if laidOutAsCard(sizes) && luhn(digits) {
					best = to
				}
			}
			if best >= 0 {
				spans = append(spans, span{run[0] + groups[from][0], run[0] + groups[best][1], mask("card")})
				from = best
			}
		}
	}

	return spans
}

func laidOutAsCard(sizes []int) bool {
	if len(sizes) == 1 {
		return sizes[0] >= 13
	}
	if slices.Equal(sizes, []int{4, 6, 5}) || slices.Equal(sizes, []int{4, 6, 4}) {
		return true
	}
	last := len(sizes) - 1

	return sizes[last] <= 4 && !slices.ContainsFunc(sizes[:last], func(size int) bool { return size != 4 })
}

func onlyDigits(s string) string {
	return strings.Map(func(c rune) rune {
		if c < '0' || c > '9' {
			return -1
		}

		return c
	}, s)
}

func luhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	for i := range len(digits) {
		digit := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		sum += digit
	}

	return sum%10 == 0
}

func isIBAN(match string) bool {
	iban := strings.ReplaceAll(match, " ", "")
	if len(iban) < 15 || len(iban) > 34 {
		return false
	}
	rest := 0
	for _, c := range []byte(iban[4:] + iban[:4]) {
		if c >= 'A' {
			rest = (rest*100 + int(c-'A') + 10) % 97
		} else {
			rest = (rest*10 + int(c-'0')) % 97
		}
	}

	return rest == 1
}

// isNIR checks the key of a French social security number, where Corsica's 2A
// and 2B count as 19 and 18.
func isNIR(match string) bool {
	digits := strings.NewReplacer("2A", "19", "2B", "18").Replace(strings.ToUpper(match))
	rest := 0
	for _, c := range []byte(digits[:13]) {
		rest = (rest*10 + int(c-'0')) % 97
	}

	return 97-rest == int(digits[13]-'0')*10+int(digits[14]-'0')
}

func isJWT(match string) bool {
	header, _, _ := strings.Cut(match, ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	var fields map[string]any

	return err == nil && json.Unmarshal(raw, &fields) == nil
}

// sensitiveNames are the Laravel SDK's default list, each found anywhere in a
// name. One with a separator inside is also found written without it.
var sensitiveNames = []string{
	"password", "passphrase", "token", "signature", "secret", "authorization", "cookie",
	"php_auth_pw", "api_key", "referer", "referrer",
	"x_real_ip", "cf_connecting_ip", "true_client_ip", "x_client_ip", "forwarded",
}

func sensitive(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(name), "-", "_")
	compact := strings.ReplaceAll(name, "_", "")

	return slices.ContainsFunc(sensitiveNames, func(n string) bool {
		return strings.Contains(name, n) || strings.Contains(n, "_") && strings.Contains(compact, strings.ReplaceAll(n, "_", ""))
	})
}

// scrubQuery masks by name the parameters of the addresses in s: a Go HTTP
// client writes the whole address, its query included, in its errors.
func scrubQuery(s string) string {
	t := &text{s: s}
	var spans []span
	end := 0
	// A value may be an address with parameters of its own, so only a masked
	// one is read to its end.
	for _, m := range parameter.FindAllStringSubmatchIndex(s, -1) {
		name, value := unescape(s[m[2]:m[3]]), m[1]
		if m[0] < end || !sensitive(name) && !slices.Contains([]string{"hash", "_hash", "sig"}, strings.ToLower(name)) {
			continue
		}
		end = len(s)
		if stop := strings.IndexAny(s[value:], "& \t\n\f\r\"'<>#"); stop >= 0 {
			end = value + stop
		}
		if end > value {
			spans = append(spans, span{value, end, scrubbed})
		}
	}
	t.replace(spans)

	return t.s
}

var (
	quotedName = regexp.MustCompile(`"([^"]*)"\s*:`)
	jsonEscape = regexp.MustCompile(`\\+(?:u[0-9A-Fa-f]{4})?`)
)

// maskNames masks by name the values of a JSON object or list written as text,
// as Scrubber does. Any other text comes back as it is.
func maskNames(s string) string {
	if start := strings.TrimLeft(s, " \t\r\n"); start == "" || start[0] != '{' && start[0] != '[' {
		return s
	}

	var value any
	decoder := json.NewDecoder(strings.NewReader(s))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil && decoder.Decode(new(any)) == io.EOF {
		masked, changed := maskValue(value)
		if !changed {
			return s
		}
		var out strings.Builder
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		if encoder.Encode(masked) != nil {
			return scrubbed
		}

		return strings.TrimSuffix(out.String(), "\n")
	}

	// It can't be masked value by value, such as when it was cut. The names of
	// JSON written inside JSON are read too, however many times it is escaped.
	plain := jsonEscape.ReplaceAllStringFunc(s, func(escaped string) string {
		_, code, _ := strings.Cut(escaped, "u")
		c, _ := strconv.ParseUint("0"+code, 16, 32)

		return strings.Trim(string(rune(c)), "\x00")
	})
	for _, m := range quotedName.FindAllStringSubmatch(plain, -1) {
		if sensitive(m[1]) {
			return scrubbed
		}
	}

	return s
}

func maskValue(value any) (masked any, changed bool) {
	inside := func(inner any) any {
		m, c := maskValue(inner)
		changed = changed || c

		return m
	}
	switch v := value.(type) {
	case string:
		m := maskNames(v)

		return m, m != v
	case []any:
		for i := range v {
			v[i] = inside(v[i])
		}
	case map[string]any:
		for name := range v {
			if sensitive(name) {
				v[name], changed = scrubbed, true
			} else {
				v[name] = inside(v[name])
			}
		}
	}

	return value, changed
}
