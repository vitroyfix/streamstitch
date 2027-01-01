.PHONY: test fixtures wasm web clean

# Synthetic MPEG-TS with known timestamp damage → fixtures/out/
fixtures:
	./fixtures/make_test_stream.sh

# Compile crates/stream-wasm for wasm32-unknown-unknown
wasm:
	cargo build -p stream-wasm --target wasm32-unknown-unknown --release

# Serve the local-first Streamstitch Studio (http://127.0.0.1:8080)
web: wasm
	python3 web/serve.py

# Full suite: Python unittest, TypeScript package tests, Rust workspace (if declared).
# When a [workspace] exists, build first so tests/test_cross.py and tests/test_wasm.py
# can find target/debug/* and target/wasm32-unknown-unknown/release/stream_wasm.wasm.
test:
	@if grep -q '^\[workspace\]' Cargo.toml 2>/dev/null; then \
		cargo build --workspace; \
		if rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$$'; then \
			cargo build -p stream-wasm --target wasm32-unknown-unknown --release; \
		fi; \
	else \
		echo "skipping cargo build: Cargo.toml has no [workspace] (Rust branch not merged yet)"; \
	fi
	python3 -m unittest discover -s tests -v
	npm test --prefix packages/stream-utils
	node --test tests/live_scope.test.mjs
	@if grep -q '^\[workspace\]' Cargo.toml 2>/dev/null; then \
		cargo test --workspace; \
	else \
		echo "skipping cargo test: Cargo.toml has no [workspace] (Rust branch not merged yet)"; \
	fi

clean:
	rm -rf fixtures/out
