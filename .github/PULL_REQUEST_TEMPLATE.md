## Summary

<!-- Describe what this PR changes and why. -->

## Related Issues

<!-- e.g. Fixes #123 -->

## Verification Checklist

- [ ] `CGO_ENABLED=0 go vet ./...` passes
- [ ] `go test -race -count=1 ./...` passes
- [ ] `make -C mydesk-c test` passes (if `mydesk-c/` was touched)
- [ ] Cross-platform `CGO_ENABLED=0` constraint preserved (no new C dependencies in Go packages)
- [ ] Documentation / i18n (`en`, `zh-CN`, `zh-TW`, `ja`) updated if user-facing behavior changed
- [ ] Changes comply with the repository licenses ([`LICENSE`](./LICENSE))
