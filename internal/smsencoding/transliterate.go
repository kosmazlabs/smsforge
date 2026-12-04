package smsencoding

import "strings"

// TransliterateTR performs the deliberately small, deterministic Turkish ASCII
// mapping used before encoding. It is not locale- or Unicode-normalization based,
// so the same input always produces byte-identical output across hosts.
func TransliterateTR(input string) string {
	return strings.Map(func(character rune) rune {
		switch character {
		case 'Ç':
			return 'C'
		case 'ç':
			return 'c'
		case 'Ğ':
			return 'G'
		case 'ğ':
			return 'g'
		case 'İ', 'I':
			return 'I'
		case 'ı', 'i':
			return 'i'
		case 'Ö':
			return 'O'
		case 'ö':
			return 'o'
		case 'Ş':
			return 'S'
		case 'ş':
			return 's'
		case 'Ü':
			return 'U'
		case 'ü':
			return 'u'
		default:
			return character
		}
	}, input)
}
