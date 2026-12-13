# legacy-service

A deliberately outdated service used to demonstrate pqscan and to pin its
behaviour in an end-to-end test (`cmd/pqscan/e2e_test.go`). Every file here
contains cryptography that pqscan should report, except the `usedforsecurity=False`
MD5 call in `tokens.py`, which it should skip.

`server.crt` is a self-signed certificate; its private key was discarded when
it was generated and is not in this repository.

```sh
go run ./cmd/pqscan examples/legacy-service
```
