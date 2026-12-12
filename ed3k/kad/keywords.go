package kad

import (
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"mymule/ed3k/identity"
)

// FileTarget is the target of a SOURCE or NOTE record.
func FileTarget(root [32]byte) ID { return ID(root[:16]) }

// KeywordTarget hashes a word already normalized and split according to §10.1.
func KeywordTarget(word string, level uint8) ID {
	digest := identity.H("ed3k v1 keyword", []byte{level}, []byte(word))
	return ID(digest[:16])
}

func normalize(text string) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	text = norm.NFKC.String(cases.Fold().String(norm.NFKC.String(text)))
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
}

// Words returns distinct words and the normalized extension of a local name.
func Words(name string) ([]string, string) {
	name = normalize(name)
	var ext string
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		candidate := []rune(name[dot+1:])
		if len(candidate) >= 1 && len(candidate) <= 8 && !slices.ContainsFunc(candidate, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsNumber(r)
		}) {
			ext = string(candidate)
		}
	}
	return splitWords(name), ext
}

// Keywords returns the words eligible for keyword publication, in file name order.
func Keywords(name string) []string {
	words, ext := Words(name)
	excluded := splitWords(ext)
	return slices.DeleteFunc(words, func(word string) bool { return len(word) < 2 || slices.Contains(excluded, word) })
}

func splitWords(text string) []string {
	var words []string
	seen := make(map[string]bool)
	add := func(chars []rune) {
		word := string(chars)
		if !seen[word] {
			words = append(words, word)
			seen[word] = true
		}
	}
	for _, word := range strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsNumber(r)
	}) {
		runes := []rune(word)
		for start := 0; start < len(runes); {
			isUnspaced := unspaced(runes[start])
			end := start + 1
			for end < len(runes) && unspaced(runes[end]) == isUnspaced {
				end++
			}
			if !isUnspaced || end-start == 1 {
				add(runes[start:end])
			} else {
				for i := start; i+1 < end; i++ {
					add(runes[i : i+2])
				}
			}
			start = end
		}
	}
	return words
}

func unspaced(r rune) bool {
	return r >= 0x3005 && r <= 0x3007 || r >= 0x3040 && r <= 0x30ff ||
		r >= 0x31f0 && r <= 0x31ff || r >= 0x3400 && r <= 0x4dbf ||
		r >= 0x4e00 && r <= 0x9fff || r >= 0x20000 && r <= 0x323af ||
		r >= 0x0e00 && r <= 0x0eff || r >= 0x1780 && r <= 0x17ff ||
		r >= 0x1000 && r <= 0x109f || r >= 0xa9e0 && r <= 0xa9ff ||
		r >= 0xaa60 && r <= 0xaa7f
}
