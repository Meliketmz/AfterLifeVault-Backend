# AfterLifeVault Backend API Referansı

Bu belge mevcut FastAPI kodunda tanımlı HTTP uç noktalarını, istek ve yanıt
şemalarını, kimlik doğrulamayı ve hata davranışlarını açıklar. Örneklerdeki
`https://api.example.com` yerine dağıtım adresinizi kullanın.

## Genel bilgiler

- Tüm API yolları büyük/küçük harfe duyarlıdır.
- JSON gövdeli isteklerde `Content-Type: application/json` gönderin.
- Kimlik doğrulamalı uç noktalar `Authorization: Bearer <access_token>` ister.
- JWT, `/api/auth/login` yanıtındaki `access_token` alanıdır; 15 dakika geçerlidir.
- `owner_user_id` veya `recipient_id` query parametresiyle sahiplik belirlenmez.
  Kullanıcı kimliği doğrulanmış JWT'den alınır.
- Tarih/saat değerleri ISO 8601 biçiminde, saat dilimi içerecek şekilde gönderilmelidir.
- API'de sayfalama veya filtre parametresi tanımlı değildir.
- Swagger arayüzü `/docs`, OpenAPI JSON belgesi `/openapi.json` adresindedir.

## Uç noktaların özeti

| Yöntem | Yol | Kimlik doğrulama | Başarılı durum |
|---|---|---:|---:|
| GET | `/health` | Hayır | 200 |
| GET | `/api/hello` | Hayır | 200 |
| POST | `/api/auth/email-verification/request` | Hayır | 202 |
| POST | `/api/auth/email-verification/confirm` | Hayır | 200 |
| POST | `/api/auth/register` | Hayır | 201 |
| POST | `/api/auth/login` | Hayır | 200 |
| POST | `/api/vault-items` | Evet | 201 |
| GET | `/api/vault-items` | Evet | 200 |
| GET | `/api/vault-items/{item_id}` | Evet | 200 |
| PUT | `/api/vault-items/{item_id}` | Evet | 200 |
| DELETE | `/api/vault-items/{item_id}` | Evet | 204 |
| POST | `/api/recipients` | Evet | 201 |
| GET | `/api/recipients` | Evet | 200 |
| GET | `/api/recipients/{recipient_id}` | Evet | 200 |
| DELETE | `/api/recipients/{recipient_id}` | Evet | 204 |
| POST | `/api/access-codes` | Evet | 201 |
| GET | `/api/access-codes` | Evet | 200 |
| GET | `/api/access-codes/{access_code_id}` | Evet | 200 |
| PUT | `/api/access-codes/{access_code_id}` | Evet | 200 |
| DELETE | `/api/access-codes/{access_code_id}` | Evet | 204 |

`/health` uygulama şemasında (Swagger/OpenAPI) gösterilmez.

## Ortak hata yanıtları

JSON hata yanıtları çoğunlukla şu biçimdedir:

```json
{
  "detail": "Hata açıklaması"
}
```

| HTTP kodu | Anlamı ve görülen davranış |
|---|---|
| 400 | E-posta doğrulama kodu geçersiz, süresi dolmuş, daha önce kullanılmış veya deneme sınırı aşılmıştır. |
| 401 | Bearer token eksik/geçersiz/süresi dolmuştur ya da giriş bilgileri hatalıdır. Korunan uç noktalarda `WWW-Authenticate: Bearer` başlığı döner. |
| 403 | Kayıt kanıtı geçersizdir, süresi dolmuştur, daha önce kullanılmıştır veya e-posta adresiyle eşleşmez. Genel yanıt `Bu kaynağa erişim izniniz yok.` şeklindedir. |
| 404 | İstenen kaynak yoktur veya başka kullanıcıya aittir. Genel 404 işleyicisi ayrıntıyı `İstenen kaynak bulunamadı.` olarak döndürür. |
| 409 | Kayıt olmaya çalışılan e-posta zaten kullanımdadır. |
| 422 | Gövde, path parametresi veya alan doğrulaması başarısızdır. Yanıtta `detail` dizisi ve alan konumu (`loc`) bulunur. Kayıt yanıtı gönderilen değerleri `input` alanında yansıtmaz. |
| 429 | E-posta doğrulama kodu için bir dakikalık gönderim bekleme süresi dolmamıştır. |
| 500 | Beklenmeyen sunucu, veritabanı, SMTP veya yapılandırma hatasıdır. |

Örnek 422 yanıtı (ayrıntı metni alana göre değişir):

```json
{
  "detail": [
    {
      "type": "missing",
      "loc": ["body", "email"],
      "msg": "Field required",
      "input": {}
    }
  ]
}
```

## Sağlık ve örnek uç noktalar

### `GET /health`

Kimlik doğrulama gerekmez. Uygulama süreç seviyesinde çalışıyorsa:

```json
{
  "status": "ok"
}
```

Bu uç nokta veritabanı bağlantısını sınamaz.

### `GET /api/hello`

Kimlik doğrulama gerekmez. Yanıt `200`:

```json
{
  "message": "Hello from FastAPI!"
}
```

## E-posta doğrulama ve hesap

### `POST /api/auth/email-verification/request`

E-posta adresine altı haneli doğrulama kodu gönderir.

İstek:

```json
{
  "email": "user@example.com"
}
```

- `email`: string, 3–320 karakter. Baş/son boşluklar kaldırılır ve küçük harfe
  dönüştürülür; mevcut doğrulama adres içinde `@` bulunmasını kontrol eder.
- Başarılı yanıt `202 Accepted`:

```json
{
  "message": "E-posta adresi kayıtlıysa doğrulama kodu gönderildi."
}
```

Yanıt, e-postanın kayıtlı olup olmadığını açıklamamak için geneldir. Kod bir
dakika geçerlidir; yeni kod istemek için bir dakika beklenir. Kodun en fazla
beş doğrulama denemesi vardır. Tekrar istek çok erken yapılırsa `429` döner.
SMTP yapılandırması veya gönderimi başarısız olursa istek `500` ile sonuçlanabilir.
Doğrulanmış bir hesap veya geçerli bir kayıt kanıtı zaten varsa uç aynı
`202` yanıtını döndürür ve yeni e-posta göndermez. Kayıt kanıtı kaybolursa
süresi dolduktan sonra yeni bir kod istenebilir.

### `POST /api/auth/email-verification/confirm`

E-postaya gönderilen kodu doğrular.

İstek:

```json
{
  "email": "user@example.com",
  "code": "042731"
}
```

- `email`: string, 3–320 karakter; baş/son boşluklar kaldırılır ve küçük harfe
  dönüştürülür.
- `code`: tam olarak altı rakam.
- Başarılı yanıt `200`:

```json
{
  "message": "E-posta başarıyla doğrulandı.",
  "registration_proof": "<kayıt kanıtı>"
}
```

Yanıtta `Cache-Control: no-store` bulunur. `registration_proof`, doğrulanan
e-posta adresine bağlı ve beş dakika geçerli tek kullanımlık bir değerdir.
İstemci bu değeri aynı e-posta adresiyle kayıt isteğinde gönderir. Kanıtı
yerel kalıcı depoya veya günlüklere yazmayın.

Kod bulunamaz, yanlış, süresi dolmuş, daha önce kullanılmış veya deneme limiti
aşılmışsa `400` ve `{"detail":"Kod geçersiz."}` döner.

### `POST /api/auth/register`

Geçerli kayıt kanıtıyla doğrulanmış e-posta için kullanıcı oluşturur. Bu uç
nokta JWT istemez.

İstek:

```json
{
  "name": "Ada Yılmaz",
  "email": "user@example.com",
  "password": "en-az-12-karakter",
  "registration_proof": "<confirm yanıtındaki kayıt kanıtı>"
}
```

- `name`: string, 1–150 karakter; boşluklardan oluşamaz, baş/son boşluklar
  kaldırılır.
- `email`: string, 3–320 karakter; normalize edilir.
- `password`: string, 12–128 karakter.
- `registration_proof`: zorunlu, 43 karakterlik URL güvenli string.

Başarılı yanıt `201 Created`:

```json
{
  "id": "8e1de990-36c0-4b59-9db6-38e49fed1a08",
  "name": "Ada Yılmaz",
  "email": "user@example.com"
}
```

Kanıt geçersizse, süresi dolmuşsa, daha önce kullanılmışsa veya e-posta
adresiyle eşleşmiyorsa `403` döner. Kanıt alanı eksikse veya biçimi
geçersizse `422` döner. Geçerli kanıtla yapılan kayıtta e-posta zaten
kayıtlıysa `409` döner. Hesap oluşturma ve kanıt tüketimi aynı veritabanı
işleminde gerçekleşir. Parola yanıtta yer almaz ve veritabanında Argon2id
özeti olarak saklanır. Korumalı uç noktaları kullanmadan önce giriş yapın.

### `POST /api/auth/login`

İstek:

```json
{
  "email": "user@example.com",
  "password": "en-az-12-karakter"
}
```

- `email`: string, 3–320 karakter; normalize edilir.
- `password`: string, 1–128 karakter.

Başarılı yanıt `200`:

```json
{
  "access_token": "<JWT>",
  "token_type": "bearer",
  "expires_in": 900,
  "user": {
    "id": "8e1de990-36c0-4b59-9db6-38e49fed1a08",
    "name": "Ada Yılmaz",
    "email": "user@example.com"
  }
}
```

Token HS256 ile imzalanır, `sub` kullanıcı UUID'sini, `iss` `afterlifevault-api`
değerini içerir ve 15 dakika sonra sona erer. Hatalı parola, bulunamayan kullanıcı,
doğrulanmamış e-posta veya parolası tanımlanmamış eski kullanıcı için aynı
`401` yanıtı döner:

```json
{
  "detail": "E-posta veya parola hatalı."
}
```

## Şifreli metin emanetleri — Faz 2A

Uç noktalar yalnızca yalıtılmış test uygulamasında etkinleştirilir. Normal
uygulama geçerli JWT ile `403`, geçersiz veya eksik JWT ile `401` döner.
Kayıt sahibi doğrulanmış JWT'den alınır. Eski kayıtlar saklanır, bu API'de
listelenmez ve bu API üzerinden değiştirilmez.

| Yöntem | Yol | Başarı | Davranış |
| --- | --- | --- | --- |
| POST | `/api/vault-items` | 201 | Yeni UUIDv4 ile oluştur. Kimlik çakışmasında `409`. |
| GET | `/api/vault-items` | 200 | Sahibin v1 kayıtlarını listele. Boşsa `[]`. |
| GET | `/api/vault-items/{item_id}` | 200 | Şifreli zarfı getir. |
| PUT | `/api/vault-items/{item_id}` | 200 | Yeni şifreli zarfla güncelle. Zarf içindeki UUID yol ile eşleşmelidir. |
| DELETE | `/api/vault-items/{item_id}` | 204 | Şifreli kaydı sil. |

Detay, güncelleme ve silme için başka hesaba ait, eski veya bulunamayan bir
kimliğe genel `404` verilir. Oluşturma ve güncelleme isteklerinin tek alanı
`content` (şifreli zarf) olmalıdır. Diğer alanlar ve geçersiz zarflar `422`
ile reddedilir. Hata yanıtı gönderilen içeriği içermez. Yanıt alanları
`id`, `owner_user_id`, `title`, `type`, `content` ve `status` olarak
kalır. `title`, `type` ve `status` sunucunun yazdığı sırasıyla
`Encrypted text`, `encrypted_text` ve `active` sabitleridir.

### Zarf ve metadata

```text
alv1.<uuid-v4>.<nonce-base64url>.<ciphertext-and-tag-base64url>.<wrapped-key-base64url>
```

Başlık ile metin, istemcide UTF-8 JSON (`title`, `text`) olarak birlikte
şifrelenir. Birlikte en fazla 64 KiB olabilirler. Her oluşturma ve düzenleme,
CSPRNG'den yeni 256 bit içerik anahtarı ve 96 bit nonce alır. Bir içerik
anahtarı tek bir kez AES-256-GCM şifrelemesi için kullanılır. Şifreli içerik
sonunda 128 bit GCM etiketi taşır. AAD, kanonik UUID'lerle UTF-8 olarak
`afterlife-vault|alv1|<sahip-uuid>|<emanet-uuid>` biçimindedir. İçerik
anahtarı, hesap kapsamındaki 256 bit sarma anahtarıyla RFC 3394 AES-KW
kullanılarak sarılır (40 bayt). Tüm ikili alanlar dolgusuz kanonik Base64URL
ile kodlanır. Sunucu zarfın biçimini denetler. Şifreli içeriğin doğruluğunu
yalnızca anahtarı tutan istemci GCM etiketiyle doğrulayabilir.

Kullanıcının verdiği başlık ve özel kategori açık alanlara yazılmaz. Sunucu
sahip ve emanet UUID'lerini, istemciye sabit olarak verilen metin türünü,
kayıt sayısı ile yaklaşık içerik uzunluğunu ve istek zamanlarını görebilir.
Gelecekte açık bir kategori veya başlık eklemek, içeriği okumadan kullanıcının
durumu hakkında çıkarım yapılmasına izin verir.

### Cihaz değişimi ve alıcı erişimi

Bu fazda sarma anahtarı sentetik testlerde bellekte üretilir. Anahtar kurtarma,
kalıcı kullanıcı yüklemesi ve alıcıya anahtar aktarımı bu fazın dışında kalır.

1. Kullanıcı kurulumu için cihazın rastgele 256 bit hesap sarma anahtarı ve
   bağımsız 256 bit kurtarma sırrı üretmesi planlanır. Sürüm, hesap kimliği ve
   rastgele salt ile HKDF-SHA-256 üzerinden bir kurtarma sarma anahtarı türetilir.
   Hesap anahtarı bu anahtar ve AES-256-GCM ile şifrelenir. Sunucuya yalnızca
   kurtarma zarfı ve açık sürüm, salt ve nonce yazılır. İlk yüklemeden önce
   kullanıcının bağımsız kurtarma kopyasıyla açılış doğrulanır.
2. Yeni cihaz, hesap doğrulamasından sonra kurtarma zarfını indirir ve
   kullanıcının kurtarma sırrıyla yerel olarak açar. Android Keystore,
   mevcut cihazdaki hesap anahtarı kopyasını korur. Kurtarma sırrı hiçbir
   istekte taşınmaz. Cihaz ve kurtarma kopyaları birlikte kaybolursa destek
   veya parola sıfırlama içeriği geri getiremez. Anahtar dönüşümü, sarılı içerik
   anahtarlarını sürümlü ve doğrulanabilir biçimde güncelleyebilmelidir.
3. Alıcının kimliği ve açık anahtarı doğrulandıktan sonra yalnızca yetkilendirilen
   emanetin içerik anahtarı alıcıya özel bir HPKE zarfına yeniden sarılabilir.
   Sahip, alıcı, emanet, anahtar sürümü ve paylaşım koşulları doğrulanabilir bir
   izin kaydına bağlanmalıdır. Alıcıya hesap sarma anahtarı verilmez. Koşullu
   paylaşım için anahtar teslimi ve iptal kuralları ayrı bir güvenlik incelemesi
   gerektirir. Daha önce teslim edilen anahtar veya plaintext geri alınamaz.

Sunuma veya dağıtıma hazırlıkta önce eski kayıtları salt okunur envanterle
belirleyin. `0002_encrypted_vault.sql` mevcut satırları değiştirmeden yeni
bir sütun ekler. Onaylı hedefte migration, yedek ve geri dönüş adımları
provadan geçtikten sonra uygulanmalıdır. Ayrı cihazlarda anahtar kurtarma,
sahiplik, anahtar dönüşümü ve kayıp cihaz senaryoları doğrulanana kadar
özellik kapalı kalmalıdır. Açmadan önce liste sayfalama sınırı, istek gövdesi
sınırı ve hassas veri içermeyen gözlemleme ayarları doğrulanmalıdır.

## Alıcılar

Tüm alıcı uç noktaları JWT ister. Alıcılar token sahibine bağlanır.

### `POST /api/recipients`

İstek:

```json
{
  "name": "Ece Yılmaz",
  "email": "ece@example.com"
}
```

- `name`: string, 1–150 karakter; boş olamaz, baş/son boşlukları kaldırılır.
- `email`: string, 3–320 karakter; normalize edilir.

Başarılı yanıt `201 Created`:

```json
{
  "id": "518d63f6-ecf3-4981-9139-478377251b50",
  "name": "Ece Yılmaz",
  "email": "ece@example.com"
}
```

### `GET /api/recipients`

JWT sahibinin alıcılarını ada ve UUID'ye göre sıralı döndürür. Query parametresi
yoktur. Başarılı yanıt `200` ve alıcı dizisidir; kayıt yoksa `[]`.

### `GET /api/recipients/{recipient_id}`

- Path parametresi `recipient_id`: UUID.
- Başarılı yanıt `200` ve alıcı nesnesidir.
- Kayıt bulunamazsa veya başka kullanıcıya aitse genel `404`.

### `DELETE /api/recipients/{recipient_id}`

- Path parametresi `recipient_id`: UUID.
- Başarılı yanıt `204 No Content`; gövde yoktur.
- Kayıt bulunamazsa veya başka kullanıcıya aitse genel `404`.
- Veritabanı ilişkileri nedeniyle alıcı silinince ona bağlı erişim kodları da
  silinir.

**Alıcı güncelleme uç noktası tanımlı değildir.**

## Erişim kodları

Tüm erişim kodu uç noktaları JWT ister. Kod, yalnızca token sahibinin alıcısına
bağlıysa görüntülenebilir veya değiştirilebilir. API yanıtlarında `code_hash`
alanı bulunmaz.

### `POST /api/access-codes`

İstek:

```json
{
  "recipient_id": "518d63f6-ecf3-4981-9139-478377251b50",
  "code_hash": "<uygulamanın oluşturduğu kod özeti>",
  "expires_at": "2030-01-01T10:00:00Z"
}
```

- `recipient_id`: UUID; ilgili alıcı mevcut kullanıcıya ait olmalıdır.
- `code_hash`: string, 1–255 karakter; boş olamaz.
- `expires_at`: saat dilimli ISO 8601 datetime ve gelecekte olmalıdır.
- `used` alanı oluşturma isteğinde alınmaz; veritabanı varsayılanı `false` olur.

Başarılı yanıt `201 Created`:

```json
{
  "id": "037d8ded-5e62-415d-b938-80f3a6dd50b3",
  "recipient_id": "518d63f6-ecf3-4981-9139-478377251b50",
  "expires_at": "2030-01-01T10:00:00Z",
  "used": false
}
```

Alıcı yoksa veya başka kullanıcıya aitse genel `404`; geçersiz alan/path değeri
`422` döner. Önemli: API `code_hash` üretmez veya algoritmasını doğrulamaz; verilen
değeri kırparak olduğu gibi saklar. İstemci hash üretmelidir.

### `GET /api/access-codes`

JWT sahibinin tüm alıcılarına bağlı erişim kodlarını sona erme zamanına göre
azalan sırayla döndürür. Query parametresi yoktur. Başarılı yanıt `200` ve
kod dizisidir; kayıt yoksa `[]`.

### `GET /api/access-codes/{access_code_id}`

- Path parametresi `access_code_id`: UUID.
- Başarılı yanıt `200` ve erişim kodu yanıt nesnesidir.
- Kod bulunamazsa veya başka kullanıcıya ait alıcıya bağlıysa genel `404`.

### `PUT /api/access-codes/{access_code_id}`

Tam güncellemedir; aşağıdaki alanların tümü zorunludur:

```json
{
  "code_hash": "<uygulamanın oluşturduğu kod özeti>",
  "expires_at": "2030-01-01T10:00:00Z",
  "used": false
}
```

- `code_hash`: string, 1–255 karakter; boş olamaz.
- `expires_at`: saat dilimli ve güncelleme anında gelecekte olmalıdır.
- `used`: boolean.

Başarılı yanıt `200` ve erişim kodu yanıt nesnesidir. Kod bulunamaz veya başka
kullanıcıya aitse genel `404`; geçersiz alan/path değeri `422`.

### `DELETE /api/access-codes/{access_code_id}`

- Path parametresi `access_code_id`: UUID.
- Başarılı silme `204 No Content`; gövde yoktur.
- Kod bulunamaz veya başka kullanıcıya aitse genel `404`.

## Veri saklama ve mevcut sınırlamalar

- Vault kayıtları PostgreSQL'de saklanır ve API'de yalnızca JWT sahibi tarafından
  erişilebilir.
- Yeni şifreli emanet API'si Faz 2A boyunca yalnızca sentetik testlerde açılır.
- Erişim kodu uç noktaları kayıt yönetimi sunar; alıcı için kod doğrulama,
  kodu tüketme veya vault içeriğini serbest bırakma uç noktası tanımlı değildir.
- `VAULT_RECIPIENT` ilişkisini yöneten HTTP uç noktası mevcut değildir.
- Alıcı güncelleme, refresh/logout, parola sıfırlama, sayfalama ve yönetici
  uç noktaları mevcut değildir.
- Eski şemadaki sahibi atanmamış alıcılar otomatik olarak kullanıcıya bağlanmaz.

## Dağıtım yapılandırması

Uygulamayı başlatmak ve API'leri kullanmak için:

- `DATABASE_URL_POOLED` veya `DATABASE_URL`: PostgreSQL bağlantı adresi.
- `JWT_SECRET_KEY`: en az 32 bayt rastgele gizli anahtar.
- E-posta doğrulama için `EMAIL_VERIFICATION_SECRET`.
- SMTP için `SMTP_SERVER`, `SMTP_LOGIN`, `SMTP_PASS`, `SMTP_PORT`, `MAIL_FROM`.
- HTTPS e-posta gönderimi için `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY` ve
  doğrulanmış gönderen için `MAIL_FROM`. Bu modda SMTP değişkenleri kullanılmaz.

Tablo ve indeksleri oluşturmak veya güncellemek için `python init_db.py`
çalıştırın. Komut kayıt kanıtı ve şifreli emanet migration dosyalarını uygular. Daha önce doğrulanmış ancak hesabı oluşturulmamış e-posta
adresleri yeni bir kod ile kayıt kanıtı almalıdır.
İlk e-posta doğrulama isteği SMTP sunucusuna erişebilmelidir.
