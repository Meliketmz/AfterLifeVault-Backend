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
| GET, POST | `/api/trusted-contacts` | Evet | 200, 201 |
| PUT, DELETE | `/api/trusted-contacts/{contact_id}` | Evet | 200, 204 |
| POST | `/api/recipients` | Evet | 200, 201 |
| GET | `/api/recipients` | Evet | 200 |
| GET | `/api/recipients/{recipient_id}` | Evet | 200 |
| PUT | `/api/recipients/{recipient_id}` | Evet | 200 |
| DELETE | `/api/recipients/{recipient_id}` | Evet | 204 |
| GET | `/api/recipient-assignments/catalog` ve `/api/recipient-assignments/{recipient_id}` | Evet | 200 |
| PUT, DELETE | `/api/recipient-assignments/{recipient_id}/{item_id}` | Evet | 204 |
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

## Şifreli metin emanetleri — Faz 2B

Uç noktalar yalnızca yalıtılmış test uygulamasında etkinleştirilir. Normal
uygulama geçerli JWT ile `403`, geçersiz veya eksik JWT ile `401` döner.
Kayıt sahibi doğrulanmış JWT'den alınır. Metin emanetleri, hesabın kurulu
kurtarma anahtarı kaydına bağlanır. Kurulum yoksa emanet uç noktaları `409`
verir. Eski kayıtlar saklanır, bu API'de listelenmez ve değiştirilmez.

| Yöntem | Yol | Başarı | Davranış |
| --- | --- | --- | --- |
| POST | `/api/vault-items` | 201 | Yeni UUIDv4 ile oluştur. Kimlik çakışmasında `409`. |
| GET | `/api/vault-items` | 200 | Sahibin v1 kayıtlarını listele. Boşsa `[]`. |
| GET | `/api/vault-items/{item_id}` | 200 | Şifreli zarfı getir. |
| PUT | `/api/vault-items/{item_id}` | 200 | Açılan sürümü `If-Match` ile gönder ve yeni şifreli zarfla güncelle. Zarf UUID’si yol ile eşleşmelidir. |
| DELETE | `/api/vault-items/{item_id}` | 204 | Açılan sürümü `If-Match` ile gönder ve şifreli kaydı sil. |

Detay, güncelleme ve silme için başka hesaba ait, eski veya bulunamayan bir
kimliğe genel `404` verilir. Oluşturma ve güncelleme isteklerinin tek alanı
`content` (şifreli zarf) olmalıdır. Diğer alanlar ve geçersiz zarflar `422`
ile reddedilir. Hata yanıtı gönderilen içeriği içermez. Yanıt alanları
`id`, `owner_user_id`, `title`, `type`, `content` ve `status` olarak
kalır. `title`, `type` ve `status` sunucunun yazdığı sırasıyla
`Encrypted text`, `encrypted_text` ve `active` sabitleridir.

Oluşturma, detay ve güncelleme yanıtı, şifreli zarfın UTF-8 baytlarının
SHA-256 özetini tırnak içinde `ETag` olarak taşır. Okunan zarf değiştiyse
güncelleme ve silme isteği `412`, `If-Match` eksikse `428` alır.
İstemci yeni sürümü yeniden okumadan eski taslağı sunucuya yazmaz.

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

### Kurtarma API’si

| Yöntem | Yol | Başarı | Davranış |
| --- | --- | --- | --- |
| GET | `/api/vault-recovery` | 200 | JWT sahibinin zarfını döndürür. Henüz kurulum yoksa `envelope: null`. |
| PUT | `/api/vault-recovery` | 200 | İlk zarfı kurar. Tam olarak aynı zarf tekrar gönderilirse başarı döner. |

Yanıt alanları `owner_user_id` ve `envelope` değerleridir. Başarılı yanıtlar
`Cache-Control: no-store` taşır. PUT yalnızca `envelope` alanını kabul eder.
Farklı bir zarf mevcut kaydı değiştiremez. Başka hesapta kullanılan anahtar
kimliği de reddedilir. İki durumda da `409` döner. Geçersiz istek `422`,
hazır olmayan kurtarma şeması `503` verir. Kurtarma anahtarı yenileme ve
silme için uç nokta yoktur.

```text
alr1.<anahtar-uuid-v4>.<salt-base64url>.<nonce-base64url>.<ciphertext-and-tag-base64url>
```

- İstemci bağımsız ve rastgele 256 bit hesap anahtarı ve 256 bit kurtarma
  sırrı üretir. Kullanıcıya bir kez `ALR1-<base64url>` olarak gösterir ve
  kurulum yazılmadan önce anahtarı yeniden girmesini ister.
- HKDF-SHA-256 ile kurtarma sarma anahtarı türetilir. Salt 32 bayt,
  nonce 12 bayttır. AES-256-GCM ile sarılan 32 baytlık hesap anahtarı,
  16 baytlık GCM etiketiyle birlikte 48 bayt yer kaplar. HKDF info ve
  GCM AAD UTF-8 kodlanır. Ortak bağlam
  `alr1|<kanonik-https-origin>|<sahip-uuid>|<anahtar-uuid>` değeridir.
  HKDF info için başına `afterlife-vault|recovery-kdf|`, GCM AAD için
  `afterlife-vault|recovery-envelope|` eklenir. İstek kurtarma sırrını
  içermez. Biçim denetimi kanonik, dolgusuz Base64URL kullanır.
- Android Keystore, yedekleme dışı yerel hesap anahtarı önbelleğini
  şifreler. Önbellek hesap ve origin bazında ayrılır ve güncel kurtarma
  zarfına bağlanır. Yeni cihazda geçerli JWT ve doğru kurtarma anahtarı
  birlikte gerekir. Cihaz ve kurtarma kopyaları kaybolursa sunucu veya
  parola sıfırlama emanetleri açamaz.
- Kasa ekranında ekran yakalama, otomatik doldurma ve Android içerik
  yakalama kapalıdır. Kurtarma alanı panoya yazmaz. Kullanıcı isterse
  kendi kopyasını yapıştırabilir. Kurtarma kodu ekran durumu veya Android
  yedeği olarak kaydedilmez.
- Anahtar dönüşümü, hesap kurtarma ve alıcıya anahtar aktarımı
  uygulanmadı. Origin değişikliği mevcut kurtarma zarfının açılmasını
  engeller ve ayrı, doğrulanmış taşıma işlemi gerektirir.

### Migration ve test kapısı

`0003_vault_recovery.sql` kurtarma tablosu ile nullable emanet anahtarı
referansını ekler. `0002_encrypted_vault.sql` ile birlikte mevcut satırları
değiştirmez. İzole geri alma provası transaction/savepoint ve ayrı
veritabanlarına `pg_dump`/`pg_restore` ile yapılır. Üretimde özellik
kapatılarak ve önceki uygulama sürümüne dönülerek geri alınabilir.
Eski yedekler, alındıkları sırada mevcut olan şifreli kayıtları geri
getirebilir. Yazılmış zarfları veya bağlı kayıtları silmek olağan geri
alma adımı değildir.

Backend normal uygulamada kapalıdır. Test uygulaması FastAPI bağımlılığını
yalıtılmış olarak değiştirir. Android’de yalnızca debug derlemesinde
`-PafterlifeVaultRecoveryTestEnabled=true` ile arayüz açılabilir. Yayın
derlemesi bu seçeneği içermez. `tests/vault_https_harness.py` geçici
PostgreSQL, sentetik hesaplar, geçici TLS sertifikası ve döngü adresiyle
sözleşme testine hizmet eder. Android HTTPS testinde güvenilen sertifika
yalnızca bu test istemcisinde yüklenir.

## Vekiller

`GET/POST /api/trusted-contacts` ve `PUT/DELETE /api/trusted-contacts/{contact_id}`
yalnızca eser sahibinin JWT'siyle kullanılır. İstek alanları `name` ve
`email`. Yanıtta bunlara ek olarak `id` ve `status: "draft"` döner.
Aynı ad ve normalize e-postayla tekrarlanan oluşturma aynı kaydı `200`
ile döndürür. Aynı adres farklı adla kullanılırsa `409` döner.

Vekil, hareketsizlik onayı için seçilen kişidir. Alıcı, bir emanete
açıkça atanabilen kişidir. Aynı e-posta ayrı rol kayıtlarında bulunabilir.
Davet ve doğrulama ile vekil ve alıcı yanıtlarında `draft`, `pending`
veya `verified` döner. Onay akışı bu fazın dışındadır.

### Vekil ve alıcı davetleri

| Yöntem ve yol | Kimlik doğrulama | Başarılı yanıt |
| --- | --- | --- |
| `POST /api/person-invitations/{role}/{person_id}` | İlgili hesabın sahibi JWT’si | `204` |
| `POST /api/person-invitations/verify` | E-postadaki davet kimliği ve kod | `204` |

Gönderme rolü `trusted-contacts` veya `recipients` değeridir. Gönderme gövde
almaz. Başka hesaba ait kayıt `404`, aynı kişi için bir dakika içinde yeniden
gönderme `429`, zaten doğrulanmış kişi `409`, sağlayıcı hatası `503` alır.
E-posta adresi sahiplik denetimiyle bulunan kişi kaydından alınır.

Doğrulama gövdesi `invitation_id` (UUID) ve `code` (altı ASCII rakamı)
alanlarını taşır. Kod 5 dakika geçerli ve tek kullanımlıktır. En fazla 5
yanlış deneme kabul edilir. Yeniden gönderim önceki davet kimliğini
geçersiz kılar. Kod, hesap, kişi, rol ve e-posta kimliklerine bağlı HMAC
olarak saklanır. Başarılı doğrulama kod özetini siler ve oturum oluşturmaz.
Geçersiz, kullanılmış veya süresi geçmiş davetlerin tamamı `400` alır.

`0005_person_invitations.sql` daveti hesap ve tek bir kişi kaydına
yabancı anahtarla bağlar. Kişi silinince veya adresi değiştirilince eski
davet ve doğrulama geçersiz olur. E-posta gönderimi mevcut Brevo/SMTP
sağlayıcısını kullanır. Gönderim sağlayıcı tarafından kabul edilene kadar
kişi taslakta kalır. Bu doğrulama emanet erişimi veya onay yetkisi vermez.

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

`PUT /api/recipients/{recipient_id}` ad ve e-postayı günceller.
Aynı ad ve normalize e-postayla tekrarlanan oluşturma `200` ile aynı
kaydı döndürür. Aynı adres farklı adla kullanılırsa `409` döner.
Alıcının ataması veya erişim kodu varsa, bunlar kaldırılana kadar adres
değişikliği `409` ile reddedilir. Ad değiştirilebilir. Alıcı silinince
bağlı atama ve kodlar silinir, emanet korunur.

## Emanet-alıcı atamaları

Bu uç noktalar yalnızca hesap sahibine açıktır. Katalog ve atama listesi
her kayıt için yalnızca `id` ve `category` döndürür. Bu fazda bağlanabilir
type `encrypted_text`, kategori `messages` değeridir. Emanet içeriği,
başlık ve anahtar yanıtta yer almaz. Katalog yalnızca sahibin etkin,
kurtarma anahtarına bağlı şifreli metin kayıtlarını gösterir.

- `GET /api/recipient-assignments/catalog` sahibin atanabilir emanetlerini döndürür.
- `GET /api/recipient-assignments/{recipient_id}` o alıcıya yapılan atamaları döndürür.
- `PUT/DELETE /api/recipient-assignments/{recipient_id}/{item_id}` atar veya
  atamayı kaldırır. Aynı istek tekrarlandığında sonuç `204` döner.
  Başka hesaba ait kimlikler veya alıcı yerine vekil kimliği `404` alır.

`0004_recipient_assignments.sql` yeni ilişkide hesap kimliğini her iki
yabancı anahtarın parçası yapar. Mevcut `VAULT_RECIPIENT` satırlarını ve
önceden yinelenmiş alıcı kayıtlarını korur. Eski ilişkiler otomatik
aktarılmaz. Bir atama veya erişim kodu emaneti açma, doğrulama, onay verme
ya da anahtar alma izni sağlamaz.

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
- Yeni şifreli emanet ve kurtarma API'leri yalnızca yalıtılmış testlerde açılır.
- Erişim kodu uç noktaları kayıt yönetimi sunar; alıcı için kod doğrulama,
  kodu tüketme veya vault içeriğini serbest bırakma uç noktası tanımlı değildir.
- Eski `VAULT_RECIPIENT` ilişkisi uygulama atama API’sine alınmaz.
- Refresh/logout, parola sıfırlama, sayfalama ve yönetici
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
çalıştırın. Komut kayıt kanıtı, şifreli emanet, kurtarma, atama ve davet
migration dosyalarını uygular. Daha önce doğrulanmış ancak hesabı oluşturulmamış e-posta
adresleri yeni bir kod ile kayıt kanıtı almalıdır.
İlk e-posta doğrulama isteği SMTP sunucusuna erişebilmelidir.

## Aktiflik kontrolü ve olay bazlı vekil onayı

| İşlem | Yetki | Sonuç |
| --- | --- | --- |
| `GET /api/activity-control` | Hesap sahibi JWT | Ayarlar ve mevcut olay özeti |
| `PUT /api/activity-control` | Hesap sahibi JWT | `interval_days` (7, 14, 30, 60, 90) ve `waiting_days` (1, 3, 7, 14, 30) |
| `POST /api/activity-control/active` | Hesap sahibi JWT | Sunucu saatiyle aktifliği doğrular, bekleyen olayı ve onaylarını iptal eder |
| `POST /api/activity-control/approve` | E-postadaki `event_id`, `approval_id`, 12 haneli `code` | 204. Authorization başlığı kabul edilmez |

İlk ayar kaydı takibi başlatır. Açık olayın bekleme süresi o olay için sabit kalır.
Sunucu `last_active_at`, `next_check_at`, `reminder_sent_at`, `wait_until` ve onay sayılarını döndürür.
Durumlar `unconfigured`, `scheduled`, `waiting`, `approvals` ve `approved`.
Beş hatalı deneme onay kodunu kilitler. Kod gönderimden sonra 7 gün geçerlidir ve bir kez kullanılabilir.
Adres değişikliği veya davet doğrulamasının kaldırılması ilgili vekilin açık olaydaki sayılan onayını geçersizleştirir.
İki farklı uygun vekilin onayı yalnızca olay durumunu değiştirir.

`0006_activity_control.sql` sonrasında zamanlayıcı `python -B -m activity_control` komutunu periyodik olarak çalıştırır.
Sağlayıcı hatası sonraki çalıştırmada yeniden denenir. Hatırlatma gönderilemezse bekleme süresi başlamaz.
Bildirim sağlayıcısının isteği kabul edip yanıtı kaybettiği durumda yeniden deneme aynı kodu içeren ikinci bir e-posta üretebilir.
Canlı zamanlayıcı kurulumundan önce test ortamında Brevo teslimatı ve çalışma aralığı ayrıca doğrulanmalıdır.

## Yetkili alıcıya şifreli metin açılımı

Bu uçlar, şifreli kasa kapısıyla birlikte yalnızca izole test uygulamasında etkinleştirilir. Üretim varsayılanı kapalıdır.

| Uç | Yetki ve veri |
| --- | --- |
| `POST /api/vault-release/challenge` | Doğrulanmış alıcı `invitation_id` değeri ve kanonik Base64URL RSA SPKI `public_key`. `challenge_id` ile cihaz anahtarı için `encrypted_proof` döner. 12 haneli kod yalnızca e-posta ile iletilir. |
| `POST /api/vault-release/authorize` | `challenge_id`, e-posta `code` değeri ve cihazda açılmış Base64URL `proof`. İlk doğrulamadan sonra açık anahtar bu davete sabitlenir. Aktif ve onaylı olay yoksa `token` boştur. |
| `GET /api/vault-release/owner/{item_id}` | Sahip JWT’si. Emanete atanmış alıcıların açık anahtarları, parmak izleri ve hazırlık durumu. |
| `PUT /api/vault-release/owner/{item_id}/{recipient_id}` | Sahip JWT’si. Güncel emanet `revision`, karşılaştırılmış `fingerprint` ve `wrapped_key`. Açık olay varken kabul edilmez. |
| `GET /api/vault-release/items` | `Authorization: Recipient <token>`. Yalnızca açılabilir emanet kimlikleri. |
| `GET /api/vault-release/items/{item_id}` | Aynı alıcı yetkisi. Başlık ve metin dahil yalnızca alv1 ciphertext, nonce, bağlama metadatası ve alıcının sarılı emanet anahtarı. |

Doğrulama isteği 1 dakika beklemeli, 5 dakika geçerli ve tek kullanımlıktır. Beş hatalı denemede kilitlenir.
Cihaz, e-posta koduna ek olarak açık anahtarına gönderilen rastgele şifreli kanıtı çözmelidir.
Alıcı oturumu 5 dakika sürer. Her okumada açık olay, iki güncel doğrulanmış vekil onayı, alıcı daveti,
atama ve güncel emanet sürümü denetlenir. Olay öncesinde hazırlanmamış zarflar teslim edilmez.
`0007_recipient_release.sql` öncesinde açılan olaylarda başlangıç zamanı bulunmadığı için erişim kapalı kalır.

Android Keystore, davet ve HTTPS origin başına dışarı çıkarılamayan bir RSA-2048 özel anahtar üretir.
RSAES-OAEP SHA-256 ve MGF1-SHA-1, Android Keystore uyumluluğu için kullanılır.
Sahip, ayrı bir güvenilir kanaldan doğruladığı SHA-256 açık anahtar parmak izini girer.
OAEP çıktısı yalnızca 32 baytlık emanet anahtarını ve sahip, alıcı, emanet, sürüm, parmak izi bağlamının
SHA-256 özetini sarar. Alv1 AES-GCM ciphertext ve AAD biçimi korunur. Sahip anahtarı ve plaintext gönderilmez.
Sunucu olay zamanlaması için güvenilen taraftır. Şifreli zarfı ve içeriği erkenden birlikte ifşa eden bir sunucu,
anahtarın sahibi olan alıcıyla işbirliği yaparsa zaman kısıtını aşabilir.

Alıcı anahtarı tek cihaza bağlıdır. Anahtar kaybolursa mevcut zarf açılamaz. Sahip, gelecekteki bir olay için
eski alıcı bağını kaldırıp yeni davet, cihaz anahtarı ve zarf hazırlayabilir. Olay sırasında anahtar değişimi yoktur.
Hazırlanmış zarfı olan emanet düzenlenmeden önce ilgili atamalar kaldırılır, güncellemeden sonra yeni zarflar hazırlanır.
Aktiflik bildirimi veya atama iptali sonraki erişimleri kapatabilir. Alıcının önceden çözdüğü içerik geri alınamaz.

## Şifreli dosya emanetleri (FAZ 6A)

Dosya emanetleri mevcut `VAULT_ITEM` ve alıcı atama/zarf akışını kullanır (`Type=encrypted_file`). Başlık,
dosya adı, MIME türü, gerçek byte sayısı ve chunk sayısı yalnızca alv1 AES-GCM manifestinde bulunur; sunucudaki
`Title` sabit ve genel değerdir. Parçalar `vault_file_chunk` tablosunda `BYTEA` olarak şifreli saklanır.
Bu MVP için ayrıca nesne deposu yoktur; PostgreSQL kalıcı dosya deposudur, Render uygulama dosya sistemi değildir.

| Uç | Yetki ve veri |
| --- | --- |
| `POST /api/vault-files/uploads` | Sahip JWT’si. `{item_id, content, transfer_size_bytes}`; `content` alv1 ile şifrelenmiş manifesttir. Aktarım boyutu gerçek boyuta değil 256 KiB’ye yuvarlanmış boyuta eşittir. `upload_id`, `chunk_size=262144`, `chunk_count` döner. |
| `PUT /api/vault-files/uploads/{upload_id}/chunks/{index}` | Sahip JWT’si. Tek bir tam boy `application/octet-stream` ciphertext chunk’ı. Sıralı, tekrar gönderim idempotent. |
| `POST /api/vault-files/uploads/{upload_id}/complete` | Sahip JWT’si. Tüm chunk’lar doğrulanınca item ve blob’ları tek transaction’da etkinleştirir. Eksik upload görünür emanet oluşturmaz. |
| `DELETE /api/vault-files/uploads/{upload_id}` | Sahip JWT’si. Yarım yüklemeyi iptal eder. |
| `PUT /api/vault-files/{item_id}/uploads` | Sahip JWT’si ve `If-Match`. Atama veya hazırlanmış alıcı zarfı varsa reddedilir. Tamamlanana kadar önceki sürüm kullanılabilir. |
| `GET /api/vault-files/items/{item_id}/chunks/{index}` | Sahip JWT’si. Yalnızca aynı hesabın etkin dosya emanetindeki ciphertext chunk’ı. |
| `GET /api/vault-release/items/{item_id}/chunks/{index}` | Alıcı token’ı. Her chunk isteğinde açık olay, iki güncel onay, doğrulanmış davet, atama ve revision tekrar denetlenir. |

Android her chunk’ı cihazda AES-256-GCM ile şifreler. Son 256 KiB chunk sıfırlarla doldurulduğu için sunucu yalnızca 256 KiB yuvarlanmış boyutu görür; gerçek boyut ve metadata şifreli manifestte kalır. GCM AAD owner, item, revision, gerçek boyut, chunk sayısı ve index’i bağlar. Alıcı data key’i FAZ 5 RSA zarfı ile kendi cihazında açar ve chunk’ları tek tek çözer. Açılan geçici dosya yalnızca özel uygulama cache’inde oluşturulur, `FileProvider` üzerinden salt-okunur paylaşılır ve 10 dakika içinde veya ekran kapanınca silinir.

PDF ve fotoğraflar için dosya başına 10 MiB, MP4 için 50 MiB; parça başına 256 KiB; hesap başına 3 bekleyen upload/100 MiB staging ve 512 MiB kalıcı şifreli chunk kotası vardır. 24 saatten eski staging kayıtları yeni upload başlarken temizlenir. Canlıya geçmeden önce ayrıca periyodik staging temizliği, PostgreSQL kapasite/backup/restore provası ve kota izleme kurulmalıdır. Migration `0008_encrypted_vault_files.sql` geriye uyumludur; yalnızca test şemasında uygulanıp rollback/repeat ve backup testlerine eklenmiştir.
