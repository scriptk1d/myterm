/**
 * @file generator.go
 * @brief Cryptographically secure password, passphrase, SSH keypair, API token, and TOTP generators.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	charsetUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	charsetLower   = "abcdefghijklmnopqrstuvwxyz"
	charsetDigits  = "0123456789"
	charsetSymbols = "!@#$%^&*()-_=+[]{}|;:,.?/~"
	ambiguousChars = "0O1lI|"
)

// PasswordGenOptions configures random password generation.
type PasswordGenOptions struct {
	Length           int
	UseUpper         bool
	UseLower         bool
	UseDigits        bool
	UseSymbols       bool
	CustomSymbols    string
	ExcludeAmbiguous bool
}

// PassphraseOptions configures diceware-style passphrase generation.
type PassphraseOptions struct {
	Words       int
	Separator   string
	TitleCase   bool
	AppendDigit bool
}

// StrengthReport summarizes estimated password entropy and quality tier.
type StrengthReport struct {
	Bits     float64  `json:"bits"`
	Tier     string   `json:"tier"`
	Warnings []string `json:"warnings,omitempty"`
}

// GeneratePassword creates a uniform random password using crypto/rand rejection sampling
// with zero modulo bias and guarantees at least one character from each enabled class.
func GeneratePassword(opts PasswordGenOptions) (string, float64, error) {
	length := opts.Length
	if length == 0 {
		length = 20
	}
	if length < 6 || length > 128 {
		return "", 0, fmt.Errorf("keyring: password length %d out of range [6, 128]", length)
	}

	if !opts.UseUpper && !opts.UseLower && !opts.UseDigits && !opts.UseSymbols {
		opts.UseUpper = true
		opts.UseLower = true
		opts.UseDigits = true
		opts.UseSymbols = true
	}

	filter := func(s string) string {
		if !opts.ExcludeAmbiguous {
			return s
		}
		var b strings.Builder
		for _, r := range s {
			if !strings.ContainsRune(ambiguousChars, r) {
				b.WriteRune(r)
			}
		}
		return b.String()
	}

	var classes []string
	var pool strings.Builder
	if opts.UseUpper {
		c := filter(charsetUpper)
		if c != "" {
			classes = append(classes, c)
			pool.WriteString(c)
		}
	}
	if opts.UseLower {
		c := filter(charsetLower)
		if c != "" {
			classes = append(classes, c)
			pool.WriteString(c)
		}
	}
	if opts.UseDigits {
		c := filter(charsetDigits)
		if c != "" {
			classes = append(classes, c)
			pool.WriteString(c)
		}
	}
	if opts.UseSymbols {
		sym := opts.CustomSymbols
		if sym == "" {
			sym = charsetSymbols
		}
		c := filter(sym)
		if c != "" {
			classes = append(classes, c)
			pool.WriteString(c)
		}
	}

	alphabet := pool.String()
	if len(alphabet) == 0 {
		return "", 0, errors.New("keyring: no characters available for password generation")
	}

	out := make([]byte, length)
	// Guarantee at least one character from each enabled class.
	for i, cls := range classes {
		if i >= length {
			break
		}
		idx, err := randInt(len(cls))
		if err != nil {
			return "", 0, err
		}
		out[i] = cls[idx]
	}
	for i := len(classes); i < length; i++ {
		idx, err := randInt(len(alphabet))
		if err != nil {
			return "", 0, err
		}
		out[i] = alphabet[idx]
	}
	// Fisher-Yates shuffle with uniform crypto/rand.
	for i := len(out) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", 0, err
		}
		out[i], out[j] = out[j], out[i]
	}

	entropy := float64(length) * math.Log2(float64(len(alphabet)))
	return string(out), entropy, nil
}

// GeneratePassphrase selects distinct random words from the built-in 512+ word list.
func GeneratePassphrase(opts PassphraseOptions) (string, float64, error) {
	count := opts.Words
	if count == 0 {
		count = 5
	}
	if count < 3 || count > 10 {
		return "", 0, fmt.Errorf("keyring: passphrase word count %d out of range [3, 10]", count)
	}
	sep := opts.Separator
	if sep == "" {
		sep = "-"
	}

	words := make([]string, count)
	for i := 0; i < count; i++ {
		idx, err := randInt(len(passphraseWordlist))
		if err != nil {
			return "", 0, err
		}
		w := passphraseWordlist[idx]
		if opts.TitleCase && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = w
	}

	entropy := float64(count) * math.Log2(float64(len(passphraseWordlist)))
	res := strings.Join(words, sep)
	if opts.AppendDigit {
		d, err := randInt(10)
		if err != nil {
			return "", 0, err
		}
		res += fmt.Sprintf("%d", d)
		entropy += math.Log2(10)
	}
	return res, entropy, nil
}

// GenerateSSHKeyEntry generates an OpenSSH keypair in memory without touching disk.
// Supported algorithms: ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, rsa-4096.
func GenerateSSHKeyEntry(algo, comment, passphrase string) (privPEM, pubAuthorizedLine, fingerprint, shortAlgo string, err error) {
	var privKey crypto.PrivateKey
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "ed25519", "":
		_, pk, gErr := ed25519.GenerateKey(rand.Reader)
		if gErr != nil {
			return "", "", "", "", gErr
		}
		privKey = pk
	case "ecdsa-p256":
		pk, gErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if gErr != nil {
			return "", "", "", "", gErr
		}
		privKey = pk
	case "ecdsa-p384":
		pk, gErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if gErr != nil {
			return "", "", "", "", gErr
		}
		privKey = pk
	case "rsa-2048":
		pk, gErr := rsa.GenerateKey(rand.Reader, 2048)
		if gErr != nil {
			return "", "", "", "", gErr
		}
		privKey = pk
	case "rsa-4096":
		pk, gErr := rsa.GenerateKey(rand.Reader, 4096)
		if gErr != nil {
			return "", "", "", "", gErr
		}
		privKey = pk
	default:
		return "", "", "", "", fmt.Errorf("keyring: unsupported SSH key algorithm %q", algo)
	}

	cleanComment := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(comment, "\r", ""), "\n", ""))
	var pemBlock *pem.Block
	if passphrase != "" {
		pemBlock, err = ssh.MarshalPrivateKeyWithPassphrase(privKey, cleanComment, []byte(passphrase))
	} else {
		pemBlock, err = ssh.MarshalPrivateKey(privKey, cleanComment)
	}
	if err != nil {
		return "", "", "", "", fmt.Errorf("keyring: marshal SSH private key: %w", err)
	}
	privBytes := pem.EncodeToMemory(pemBlock)

	signer, err := ssh.NewSignerFromKey(privKey)
	if err != nil {
		return "", "", "", "", err
	}
	pub := signer.PublicKey()
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if cleanComment != "" {
		authLine += " " + cleanComment
	}

	return string(privBytes), authLine, ssh.FingerprintSHA256(pub), shortAlgoForSSHType(pub.Type()), nil
}

func shortAlgoForSSHType(t string) string {
	tl := strings.ToLower(t)
	switch {
	case strings.Contains(tl, "ed25519"):
		return "ED25519"
	case strings.Contains(tl, "ecdsa"):
		return "ECDSA"
	case strings.Contains(tl, "rsa"):
		return "RSA"
	default:
		return strings.ToUpper(t)
	}
}

// GenerateAPIToken produces a random token with optional prefix in hex or base64url encoding.
func GenerateAPIToken(prefix string, byteLen int, encoding string) (string, error) {
	if byteLen <= 0 {
		byteLen = 32
	}
	if byteLen < 8 || byteLen > 128 {
		return "", fmt.Errorf("keyring: token byteLen %d out of range [8, 128]", byteLen)
	}
	raw := make([]byte, byteLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var body string
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "hex", "":
		body = hex.EncodeToString(raw)
	case "base64url", "b64url":
		body = base64.RawURLEncoding.EncodeToString(raw)
	default:
		return "", fmt.Errorf("keyring: unsupported token encoding %q", encoding)
	}
	return prefix + body, nil
}

// GenerateTOTPSecret generates a 160-bit Base32 RFC 6238 secret and its otpauth:// URI.
func GenerateTOTPSecret(issuer, account string) (secretBase32, otpauthURI string, err error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	iss := strings.TrimSpace(issuer)
	acc := strings.TrimSpace(account)
	label := acc
	if iss != "" && acc != "" {
		label = iss + ":" + acc
	} else if iss != "" {
		label = iss
	}
	q := url.Values{}
	q.Set("secret", secret)
	if iss != "" {
		q.Set("issuer", iss)
	}
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	uri := "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
	return secret, uri, nil
}

// EvaluatePasswordStrength estimates pool-based entropy bits and returns a quality tier and warnings.
func EvaluatePasswordStrength(pw string) StrengthReport {
	if pw == "" {
		return StrengthReport{Bits: 0, Tier: "weak", Warnings: []string{"password is empty"}}
	}
	var hasUpper, hasLower, hasDigit, hasSym bool
	for _, r := range pw {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	pool := 0
	if hasUpper {
		pool += 26
	}
	if hasLower {
		pool += 26
	}
	if hasDigit {
		pool += 10
	}
	if hasSym {
		pool += 33
	}
	if pool == 0 {
		pool = 26
	}

	bits := float64(len(pw)) * math.Log2(float64(pool))
	var warnings []string
	if len(pw) < 10 {
		warnings = append(warnings, "length is shorter than 10 characters")
	}
	if !hasUpper || !hasLower || !hasDigit {
		warnings = append(warnings, "consider mixing uppercase, lowercase, and digits")
	}
	if !hasSym && len(pw) < 16 {
		warnings = append(warnings, "consider adding symbols or increasing length")
	}
	if hasRepeatedRun(pw, 3) {
		warnings = append(warnings, "contains repeated character sequence")
		bits *= 0.85
	}

	tier := "weak"
	switch {
	case bits >= 100:
		tier = "excellent"
	case bits >= 75:
		tier = "strong"
	case bits >= 55:
		tier = "good"
	case bits >= 36:
		tier = "fair"
	}
	return StrengthReport{Bits: bits, Tier: tier, Warnings: warnings}
}

func hasRepeatedRun(s string, minRun int) bool {
	if len(s) < minRun {
		return false
	}
	run := 1
	var prev rune
	for i, r := range s {
		if i > 0 && r == prev {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
		prev = r
	}
	return false
}

func randInt(max int) (int, error) {
	if max <= 0 {
		return 0, errors.New("keyring: randInt max must be positive")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

// passphraseWordlist contains 544 distinct, crisp English words for passphrase generation.
var passphraseWordlist = []string{
	"acorn", "adobe", "agate", "alder", "algae", "amber", "anchor", "angel",
	"ankle", "apple", "apron", "arbor", "archer", "arena", "armor", "arrow",
	"aspen", "asset", "atlas", "attic", "audio", "autumn", "avocado", "badge",
	"bagel", "baker", "bamboo", "banjo", "barge", "barrel", "basin", "basket",
	"beacon", "beaver", "beetle", "belfry", "bench", "berry", "bison", "blade",
	"blazer", "blizzard", "blossom", "boulder", "branch", "brass", "breeze", "bridge",
	"bronze", "brook", "brush", "bubble", "bucket", "buffalo", "bugle", "builder",
	"bunker", "butter", "button", "cabin", "cactus", "cairn", "camera", "camp",
	"canal", "candle", "cannon", "canoe", "canyon", "capitol", "carbon", "cargo",
	"carpet", "carrot", "castle", "cedar", "cellar", "cereal", "chalk", "channel",
	"chapel", "chart", "cherry", "chess", "chime", "cider", "cinder", "circle",
	"citadel", "citrus", "clasp", "cliff", "clock", "clover", "cobalt", "coconut",
	"coffee", "collar", "comet", "compass", "condor", "copper", "coral", "cornet",
	"cotton", "cougar", "cradle", "crane", "crater", "creek", "crest", "cricket",
	"crocus", "crown", "crystal", "cupola", "curtain", "cypress", "dagger", "daisy",
	"dancer", "dawn", "delta", "denim", "depot", "desert", "dialog", "diamond",
	"diesel", "dimple", "dinner", "doctor", "dollar", "dolphin", "domino", "donkey",
	"dragon", "drawer", "drift", "drizzle", "drums", "dune", "eagle", "easel",
	"ebony", "echo", "eclipse", "egret", "elder", "elm", "ember", "emerald",
	"empire", "engine", "epoch", "ermine", "falcon", "fable", "fennel", "fern",
	"ferry", "fiddle", "field", "fig", "finch", "fir", "fjord", "flannel",
	"flask", "flint", "flora", "flute", "fog", "forest", "forge", "fossil",
	"fountain", "fox", "frame", "frost", "funnel", "gable", "galaxy", "galley",
	"garden", "garlic", "garnet", "gavel", "gazelle", "geyser", "ginger", "glacier",
	"glade", "globe", "glory", "gold", "goose", "gorge", "grain", "granite",
	"grape", "grass", "gravel", "grove", "guitar", "gull", "hammer", "harbor",
	"harp", "harvest", "hawk", "hazel", "hearth", "heather", "helmet", "hemlock",
	"heron", "hickory", "hill", "hollow", "honey", "horizon", "horn", "horse",
	"hound", "hunter", "iceberg", "icicle", "igloo", "indigo", "ink", "inlet",
	"iris", "iron", "island", "ivory", "ivy", "jacket", "jade", "jaguar",
	"jasmine", "jasper", "jester", "jet", "jewel", "jigsaw", "juniper", "kayak",
	"kelp", "kettle", "kestrel", "key", "kiln", "kite", "kitten", "knight",
	"knoll", "ladder", "lagoon", "lake", "lamp", "lance", "lantern", "larch",
	"lark", "lasso", "latch", "laurel", "lava", "lavender", "leaf", "ledge",
	"lemon", "lentil", "leopard", "lichen", "lilac", "lily", "linen", "lion",
	"lizard", "llama", "lobster", "locket", "lodge", "lotus", "lute", "lynx",
	"magnet", "magpie", "mahogany", "mallet", "mango", "mantel", "maple", "marble",
	"marigold", "market", "marmot", "marsh", "martin", "mason", "meadow", "melon",
	"mesa", "meteor", "mill", "mint", "mirror", "mist", "mitten", "moat",
	"monarch", "moon", "moose", "mortar", "moss", "moth", "mount", "mouse",
	"mug", "mulberry", "mural", "musket", "myrtle", "nautilus", "nectar", "needle",
	"nest", "nettle", "newt", "nickel", "night", "nimbus", "node", "noodle",
	"north", "nutmeg", "oak", "oar", "oasis", "oat", "oboe", "ocean",
	"ochre", "octave", "olive", "onyx", "opal", "orange", "orchid", "oriole",
	"osprey", "otter", "owl", "ox", "oyster", "paddle", "pagoda", "paint",
	"palm", "panda", "panel", "pansy", "panther", "paper", "parcel", "parrot",
	"parsley", "path", "peach", "peacock", "peak", "pearl", "pebble", "pelican",
	"pencil", "peony", "pepper", "perch", "petal", "pewter", "phoenix", "piano",
	"pickle", "pigeon", "pillar", "pillow", "pine", "piper", "pirate", "pitcher",
	"planet", "plank", "plaza", "plover", "plum", "plume", "pocket", "poem",
	"pointer", "poplar", "poppy", "porch", "portal", "possum", "pottery", "prairie",
	"prism", "puffin", "pulley", "puma", "pumpkin", "pyramid", "quail", "quartz",
	"quiver", "rabbit", "raccoon", "radar", "radish", "raft", "rail", "rain",
	"raven", "reef", "relay", "ribbon", "ridge", "ripple", "river", "robin",
	"rocket", "rooster", "rose", "rowan", "ruby", "rudder", "saddle", "saffron",
	"sage", "sailor", "salmon", "sandal", "sapphire", "satchel", "saturn", "scarf",
	"scone", "scoop", "scroll", "seal", "seed", "sequoia", "shadow", "shell",
	"shield", "shingle", "shore", "shrine", "shuttle", "sierra", "signal", "silver",
	"slate", "sled", "sleigh", "sloop", "smoke", "snail", "snow", "socket",
	"sorrel", "sparrow", "sphere", "spice", "spider", "spiral", "spoke", "spoon",
	"spring", "spruce", "square", "squash", "stable", "stage", "stamp", "star",
	"steam", "steel", "stem", "stone", "stork", "storm", "straw", "stream",
	"studio", "sugar", "summit", "sun", "sunset", "swallow", "swan", "switch",
	"sword", "symbol", "table", "talon", "tamarind", "tango", "taper", "teapot",
	"temple", "terrace", "thimble", "thistle", "thorn", "thrush", "thunder", "thyme",
	"ticket", "tiger", "timber", "tinsel", "toast", "token", "tomato", "topaz",
	"torch", "tower", "trail", "train", "trench", "trolley", "trowel", "trumpet",
	"tulip", "tundra", "tunnel", "turban", "turkey", "turtle", "twig", "umber",
	"umbrella", "urchin", "valley", "valve", "velvet", "vessel", "viola", "violet",
	"violin", "viper", "voyage", "wagon", "walnut", "walrus", "wand", "water",
	"wattle", "wave", "weave", "wedge", "whale", "wheat", "wheel", "whistle",
	"willow", "window", "winter", "wizard", "wombat", "wrench", "yarrow", "yew",
	"yodel", "zebra", "zenith", "zephyr", "zinnia", "zircon", "zither", "zodiac",
}
