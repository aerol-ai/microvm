# Aerol.ai MicroVM TypeScript SDK

A TypeScript client for the Aerol.ai MicroVM sandbox API.

## Install

```bash
npm install @aerol-ai/aerolvm-sdk
```

## Usage

```typescript
import { MicroVM } from "@aerol-ai/aerolvm-sdk";

const client = new MicroVM(); // reads SB_API_URL and SB_PAT_TOKEN

const sandbox = await client.create({ image: "python:3.12-slim" });
const result = await sandbox.exec(`python3 -c "print('Hello from AerolVM!')"`);
console.log(result.stdout);

await sandbox.destroy();
```

## Confidential sandboxes: sealed env

A confidential sandbox refuses plain `env`, because the host would see it.
Put the env in `confidential.env` instead, with your KMS env key's public key
in `confidential.envKey` (what `aws kms get-public-key --query PublicKey
--output text` prints). `create` seals the env in your process; only the
sandbox's measured guest can open it. The image must be named by its digest,
so a fluent `Image` cannot be used.

```typescript
const sandbox = await client.create({
	image: "registry.example.com/team/app@sha256:<64 hex>",
	confidential: { env: { API_TOKEN: "..." }, envKey: envKeyPublicKey },
});
console.log(sandbox.confidential); // { profile: "sealed", sealedEnv: true, envDigest: "sha256:..." }
```

Each `create` call seals anew. With your own `idempotencyKey`, a second
`create` call gets `idempotency_key_reused`; get the sandbox instead.
