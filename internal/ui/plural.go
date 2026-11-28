package ui

import "fmt"

// plural formats n with the <base>_one, <base>_few or <base>_many text for
// lang: Russian picks by the last digits, other languages by n == 1.
func plural(lang, base string, n int) string {
	key := base + "_many"
	if lang == "ru" {
		if digits := n % 100; digits < 11 || digits > 14 {
			switch n % 10 {
			case 1:
				key = base + "_one"
			case 2, 3, 4:
				key = base + "_few"
			}
		}
	} else if n == 1 {
		key = base + "_one"
	}
	return fmt.Sprintf(translations[lang][key], n)
}
