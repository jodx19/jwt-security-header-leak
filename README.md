# JWT WWW-Authenticate Header Reflection (PoC)

A small ASP.NET Core minimal API that demonstrates the behavior described in [dotnet/aspnetcore#57356](https://github.com/dotnet/aspnetcore/issues/57356): when `JwtBearerHandler` rejects a token, the `WWW-Authenticate` response header can include values taken from the token itself, such as the issuer.

This repository is a proof of concept for that issue. It is not a library and it does not change ASP.NET Core.

## What it shows

The app protects `/secure` with JWT bearer authentication and accepts only issuer `valid-issuer` and audience `valid-audience`. It then builds its own tokens with a different issuer, calls `/secure` with them, and reports the `WWW-Authenticate` header it gets back.

With the issuer set to `EVIL_ISSUER_LEAKED`, the response header contains that attacker-chosen value:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token", error_description="The issuer 'EVIL_ISSUER_LEAKED' is invalid"
```

The risk areas described in the original write-up:

| Area | Concern |
| --- | --- |
| Reflection | Client-supplied token values are echoed back in a response header. |
| Header injection | An issuer containing line-break characters is a possible injection vector. |
| Log poisoning | If an app logs `error_description`, token-controlled text ends up in its logs. |
| Error status | Control characters in the issuer can lead to a failed request instead of a clean 401. |

The behavior of newer ASP.NET Core versions may differ from what the issue reported. Check the issue thread for its current status.

## Endpoints

| Route | Description |
| --- | --- |
| `GET /secure` | Requires a valid bearer token. |
| `GET /poc/leak` | Sends a token with issuer `EVIL_ISSUER_LEAKED` to `/secure` and returns the status code and `WWW-Authenticate` header. |
| `GET /poc/crash` | Sends a token whose issuer contains line-break characters and returns the result, or the error if the request fails. |

## Run it

```bash
dotnet run --urls http://localhost:5001
```

Then:

```bash
curl http://localhost:5001/poc/leak
```

Example response shape:

```json
{
  "statusCode": 401,
  "wwwAuthenticate": "Bearer error=\"invalid_token\", error_description=\"The issuer 'EVIL_ISSUER_LEAKED' is invalid\"",
  "note": "LEAK: The WWW-Authenticate header reflects the user-supplied issuer/audience!"
}
```

An `.http` file is included for sending the same requests from an editor.

## How it works

- `Program.cs` configures `AddJwtBearer` with issuer and audience validation and a dummy symmetric key that is only used for this demo.
- `CreateJwt` builds an HS256 token by hand with the issuer and audience you choose.
- `SendAndCapture` calls `/secure` with that token and reads the `WWW-Authenticate` header from the response.

## Suggested mitigation

From the original issue: sanitize token-derived values before writing them into the header, and fall back to a generic message when a value contains characters that are not safe for a header.

```csharp
var sanitizedIssuer = SanitizeForHeader(validationFailure.InvalidIssuer);
errorDescription = sanitizedIssuer != null
    ? $"The issuer '{sanitizedIssuer}' is invalid"
    : "The issuer is invalid";
```

`SanitizeForHeader` is illustrative and is not defined in this repository.

## Note

The signing key in `Program.cs` is a dummy value for the demo. Do not reuse it.
