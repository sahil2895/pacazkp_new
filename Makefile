.PHONY: setup install backend benchmark prove verify clean

setup:
	@echo "Running trusted setup (downloads ~420MB PTAU file first time)..."
	bash zk/setup.sh

install:
	@echo "Installing root dependencies..."
	npm install
	@echo "Installing backend dependencies..."
	cd backend && npm install

backend:
	cd backend && npm run dev

benchmark:
	node experiments/benchmark.js

prove:
	node zk/prove.js zk/input_template.json

verify:
	node zk/verify.js zk/proof.json zk/public.json zk/keys/verification_key_d10.json

clean:
	rm -f zk/keys/*.zkey zk/keys/*.json
	rm -f zk/*.r1cs zk/*.sym
	rm -rf zk/pa_d10_js zk/pa_d20_js zk/pa_d30_js
	rm -f zk/proof.json zk/public.json zk/witness.wtns
	@echo "Cleaned all generated ZK artifacts."
