import assert from "node:assert/strict";
import test from "node:test";
import {readSecurityApiConfig} from "../lib/api-config.ts";

const organization = "5a126d79-d6e3-436a-9acd-c10b984d6711";
const production = {NODE_ENV: "production", ONESA_ORGANIZATION_ID: organization};

test("documented HTTPS origins resolve the same way for status and BFF requests", () => {
  for (const origin of ["https://api.example.test", "https://api.example.test/"]) {
    assert.deepEqual(readSecurityApiConfig({...production, ONESA_API_ORIGIN: origin}), {
      origin: "https://api.example.test", organization,
    });
  }
});

test("invalid origins and missing tenant configuration fail closed", () => {
  for (const origin of [
    "http://api.example.test", "https://operator@api.example.test", "https://api.example.test/path",
    "https://api.example.test/?flag=true", "https://api.example.test/#fragment", "https://",
    "https://api.example.test:invalid", "https://api.example.test\\path",
  ]) {
    assert.equal(readSecurityApiConfig({...production, ONESA_API_ORIGIN: origin}), null, origin);
  }
  assert.equal(readSecurityApiConfig(production), null);
  assert.equal(readSecurityApiConfig({...production, ONESA_API_ORIGIN: "https://api.example.test", ONESA_ORGANIZATION_ID: "invalid"}), null);
});

test("the isolated development Compose origin keeps its HTTP port", () => {
  assert.deepEqual(readSecurityApiConfig({
    NODE_ENV: "development", ONESA_API_ORIGIN: "http://api:8080/", ONESA_ORGANIZATION_ID: organization,
  }), {origin: "http://api:8080", organization});
});
