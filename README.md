# laravel-go-webhooks

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-webhooks/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-webhooks/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-webhooks) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-webhooks/) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Sign and verify Standard Webhooks v1 with HMAC-SHA256 in Go. Add route middleware to authenticate the exact request body before your Laravel for Go handler runs.

## Quick start

```shellscript
go get github.com/bowerbird-si/laravel-go-webhooks
```

```go
package webhooks_test

import (
	"fmt"
	"strconv"

	"github.com/bowerbird-si/laravel-go-webhooks"
)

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
```

The same code is in [`example_test.go`](example_test.go); CI compiles and runs it. See [`laravelwebhooks/example_test.go`](laravelwebhooks/example_test.go) for route middleware setup.

## Installation and configuration

Import `github.com/bowerbird-si/laravel-go-webhooks` for framework-free signing and verification (Go standard library only). Import `github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks` to attach `VerifyWebhook` route middleware in Laravel for Go v0.7.

Read [Getting started](docs/getting-started.md) for route setup, body limits, and error responses.

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-webhooks` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
29 tests · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-webhooks`](https://github.com/bowerbird-si/laravel-rust-webhooks): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Implements the symmetric signature scheme from the [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
