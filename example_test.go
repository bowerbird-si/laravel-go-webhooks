package webhooks_test

import (
	"fmt"
	"strconv"

	"github.com/bowerbird-si/laravel-go-webhooks"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	endpoint, err := webhooks.NewFromSerializedSecret(
		"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
	)
	if err != nil {
		panic(err)
	}

	id := "msg_example"
	var timestamp int64 = 1_750_000_000
	payload := []byte(`{"type":"order.created"}`)

	signature, err := endpoint.Sign(id, timestamp, payload)
	if err != nil {
		panic(err)
	}

	err = endpoint.Verify(id, strconv.FormatInt(timestamp, 10), signature, payload, timestamp+10)
	fmt.Println(err == nil)
	// Output: true
}
