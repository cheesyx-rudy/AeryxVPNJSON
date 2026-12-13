# JSON subscription format

This document defines only the transport-level JSON shape used by subscription files. It does not prescribe runtime settings or claim that a profile is operational.

## Top-level structure

A subscription document is a UTF-8 JSON file whose root value is a non-empty array. Each array element is a JSON object representing one complete profile.

```json
[
  {
    "remarks": "Example profile",
    "metadata": {
      "source": "example"
    }
  }
]
```

The example illustrates the container shape only. Its properties are illustrative metadata, not runtime configuration.

## Strict JSON requirements

- Use double quotes for strings and property names.
- Do not use comments, trailing commas, or unquoted property names.
- Use valid JSON values: object, array, string, number, boolean, or null.
- Encode the file as UTF-8.
- Keep each profile as one object in the root array; do not wrap the array in another object.
- Preserve unknown properties. This generic contract does not rewrite or normalize profile contents.

## Validation boundaries

Passing this schema confirms only that the document is a non-empty array of objects. It does not establish that runtime-specific fields are supported, that references are meaningful, or that a profile can be started or reached. Those checks require a separate validator for the target runtime and, where applicable, a separate end-to-end test.

## Schema

See [subscription-array.schema.json](../schemas/subscription-array.schema.json).
