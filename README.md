# JWT WWW-Authenticate Header Leak

إثبات لمشكلة أمان في `JwtBearerHandler` في ASP.NET Core — حيث أن الـ `WWW-Authenticate` Response Header **يعكس بيانات من JWT التوكن** (user input) بدون sanitize.

> مستند على الإيشو الأصلي: [dotnet/aspnetcore#57356](https://github.com/dotnet/aspnetcore/issues/57356)

---

## المشكلة

لما يتبعت JWT توكن غير صالح (issuer أو audience غلط)، الـ `JwtBearerHandler` بيرد بـ 401 ومعاها `WWW-Authenticate` header فيه `error_description` جاي من التوكن نفسه.

**مثال:**
بعمل JWT فيه:

```json
{ "iss": "EVIL_ISSUER_LEAKED", "aud": "valid-audience" }
```

السيرفر يرد:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token", error_description="The issuer 'EVIL_ISSUER_LEAKED' is invalid"
```

لاحظ إن `EVIL_ISSUER_LEAKED` — وهي قيمة أنا اللي حطيتها في التوكن — **رجعت لي في الـ Response Header**. ده يعتبر **Leak للمعلومات** و **فتحة لـ Header Injection**.

---

## المخاطر

| الخطورة | الشرح |
|---------|-------|
| **معلومات** | أي حد يقدر يختبر ويشوف إيه القيم اللي بيرجعها السيرفر |
| **Header Injection** | لو حطيت `\r\n` في issuer، تقدر تحقن Header كامل (Kestrel بيمنعها ويجيب 500) |
| **Log Poisoning** | لو السيرفر يسجل `error_description` في الـ Log، تقدر تحقن سطور في الـ Log |
| **500 بدل 401** | لو فيه control characters، السيرفر يرمي Exception ويجيب 500 Internal Error بدال 401 |

---

## إزاي تشغل الـ Demo

```
dotnet run
```

### الـ Endpoints

| المسار | الوصف |
|--------|-------|
| `GET /secure` | يحتاج Bearer token صالح |
| `GET /poc/leak` | يبعت JWT بـ issuer = `EVIL_ISSUER_LEAKED` ويريك الـ Leak |
| `GET /poc/crash` | يبعت JWT بـ issuer فيه `\n\r` ويوريك لو السيرفر انهار |

### مثال تشغيل

```bash
#第一 الـ Leak
curl http://localhost:5001/poc/leak

# النتيجة:
{
  "statusCode": 401,
  "wwwAuthenticate": "Bearer error=\"invalid_token\", error_description=\"The issuer 'EVIL_ISSUER_LEAKED' is invalid\"",
  "note": "LEAK: The WWW-Authenticate header reflects the user-supplied issuer/audience!"
}
```

---

## إزاي الكود شغال

### 1. Setup JWT

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "valid-issuer",
            ValidateAudience = true,
            ValidAudience = "valid-audience"
        };
    });
```

السيرفر يقبل فقط التوكن الـ Issuer = `valid-issuer` و Audience = `valid-audience`.

### 2. إنشاء JWT خبيث

دالة `CreateJwt` بتركب JWT يدويًا بـ issuer اللي أنا عايزه (حتى لو خبيث) وتوقعه بـ HMACSHA256.

### 3. إرسال واستقبال

دالة `SendAndCapture`:
1. تبعت التوكن لـ `/secure`
2. تقرأ الـ `WWW-Authenticate` header من الرد
3. لو لقت `EVIL` جواها → ده الـ Leak

---

## الحل

في الإيشو الأصلي، الحل المقترح هو:
- **Sanitize** الـ `error_description` قبل ما تنحط في Header
- لو القيمة فيها حروف مش مسموح بها، استخدم **رسالة عامة** (generic message)
- ما تعرضش `InvalidIssuer` أو `InvalidAudience` من التوكن مباشرة

```csharp
// مثال للحل:
var sanitizedIssuer = SanitizeForHeader(validationFailure.InvalidIssuer);
errorDescription = sanitizedIssuer != null 
    ? $"The issuer '{sanitizedIssuer}' is invalid" 
    : "The issuer is invalid";
```

---

## التشغيل

```bash
dotnet run --urls http://localhost:5001
```

ثم افتح:
- `http://localhost:5001/poc/leak` — يشوف الـ Leak
- `http://localhost:5001/poc/crash` — يشوف الـ Crash (500) مع control characters
