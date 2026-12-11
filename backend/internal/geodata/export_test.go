package geodata

import "context"

func SetFetchForTest(f func(context.Context, string, int64) ([]byte, error)) func() {
	previous := fetch
	fetch = f
	return func() { fetch = previous }
}
