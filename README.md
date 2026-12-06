# AfterLifeVault Backend

FastAPI ve uzak PostgreSQL bağlantı havuzu içeren küçük bir backend uygulaması.

## Kurulum

```bash
git clone https://github.com/Meliketmz/AfterLifeVault-backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`.env` dosyasını oluşturup PostgreSQL bağlantı bilgilerini ekleyin:

```env
DATABASE_URL_POOLED="postgresql://..."
DATABASE_URL="postgresql://..."
JWT_SECRET_KEY="32-bayttan-uzun-rastgele-bir-anahtar"
```

`DATABASE_URL_POOLED` varsa öncelikli olarak kullanılır.
JWT anahtarı için üretimde en az 32 baytlık rastgele bir değer kullanın ve
`.env` dosyasını sürüm kontrolüne eklemeyin. Erişim tokenları 15 dakika geçerlidir.

Mail gönderimi için SMTP bilgilerini de ekleyin:

```env
SMTP_SERVER="smtp.example.com"
SMTP_LOGIN="user@example.com"
SMTP_PASS="your-password"
SMTP_PORT=587
MAIL_FROM="source@example.com"
EMAIL_VERIFICATION_SECRET="long-random-secret"
```

`EmailSender` sınıfı 465 portunda SSL, diğer portlarda STARTTLS kullanır.
Render üzerinde 587 bağlantısı zaman aşımına uğrarsa Brevo için `SMTP_PORT=2525`
kullanın; bu port da STARTTLS kullanır.

Render Free üzerinde HTTPS ile e-posta göndermek için `EMAIL_PROVIDER=brevo`,
`BREVO_API_KEY` ve Brevo'da doğrulanmış gönderen olarak `MAIL_FROM` tanımlayın.
API anahtarını yalnızca Render Environment ayarlarında saklayın. SMTP varsayılan
taşıyıcıdır. HTTPS seçildiğinde SMTP ayarları kullanılmaz. Kayıt akışı için
`EMAIL_VERIFICATION_SECRET` ve giriş için `JWT_SECRET_KEY` ayrıca gereklidir.

## E-posta doğrulama

```text
POST /api/auth/email-verification/request
POST /api/auth/email-verification/confirm
```

Kodlar 1 dakika geçerlidir. Yeni kod gönderme aralığı 1 dakika, doğrulama
denemesi ise kod başına en fazla 5 kezdir.
Yeni kullanıcılar için kodlar `EMAIL_VERIFICATION` tablosunda tutulur. Kod
doğrulandığında sunucu aynı e-posta adresiyle kullanılabilen beş dakikalık
bir kayıt kanıtı döndürür. Sunucu kanıtın yalnızca özetini saklar.

## Kullanıcı hesabı ve sunucu tarafı veriler

Kayıt öncesinde e-posta doğrulanmalıdır. Doğrulama sonrasında:

```text
POST /api/auth/register
POST /api/auth/login
```

Kayıt gövdesi `name`, `email`, en az 12 karakterli `password` ve doğrulama
yanıtındaki `registration_proof` alanlarını alır. Hesap kaydı ve kanıt tüketimi
aynı veri tabanı işleminde tamamlanır.
Başarılı giriş, `Authorization: Bearer <access_token>` başlığıyla gönderilmesi
gereken 15 dakikalık JWT döndürür. Parolalar Argon2id ile özetlenerek saklanır;
JWT imzaları sunucudaki `JWT_SECRET_KEY` ile doğrulanır.

Vault kayıtları PostgreSQL'de tutulur. Vault, alıcı ve erişim kodu uç noktaları
kimlik doğrulama gerektirir ve yalnızca giriş yapan kullanıcının kendi kayıtlarına
erişmesine izin verir. `owner_user_id` ve `recipient_id` sorgu parametreleri yerine
kimlik doğrulanmış JWT kullanılır.

Şema güncellemesi mevcut vault kayıtlarını korur. Daha önce oluşturulmuş ve sahibi
atanmamış `RECIPIENT` kayıtları otomatik olarak bir kullanıcıya bağlanamaz; bu
kayıtlar yeni sahiplik denetiminden geçemez ve ayrıca güvenli biçimde taşınmalıdır.

## Veritabanını oluşturma

Tabloları ve gerekli indexleri Neon üzerinde oluşturmak için:

```bash
python init_db.py
```

Komut temel şemayla birlikte
[`0001_registration_proof.sql`](./migrations/0001_registration_proof.sql)
migration'ını uygular. Tekrar çalıştırılabilir ve mevcut tabloları korur.

## Entegrasyon testleri

Test bağımlılıklarını izole bir Python ortamında kurun.

```bash
pip install -r requirements-test.txt
python -m unittest discover -s tests -v
```

Testleri çalıştırmadan önce `AFTERLIFE_TEST_DATABASE_URL` değişkenini
`127.0.0.1` üzerindeki geçici `afterlife_auth_test` PostgreSQL veritabanına
yönlendirin. Değişken sağlanmazsa entegrasyon testleri atlanır. Testler geçici
bir şema ve sentetik hesaplar oluşturur, SMTP gönderimini taklit eder ve
testler için rastgele anahtarlar üretir.

## Çalıştırma

```bash
uvicorn main:app --reload
```

API: <http://127.0.0.1:8000/api/hello>  
Swagger dokümantasyonu: <http://127.0.0.1:8000/docs>

Tüm uç noktalar, alan doğrulamaları, örnek istek/yanıtlar ve hata kodları için
[API_REFERENCE.md](./API_REFERENCE.md) dosyasına bakın.

Vault CRUD endpointleri `/api/vault-items` altında bulunur; kayıt oluştururken
`title`, `type`, `content` ve isteğe bağlı `status` gönderilir. Kaydın sahibi
JWT'den belirlenir, istemciden kullanıcı ID'si alınmaz.

Alıcılar `/api/recipients` üzerinden yönetilir. Access Code işlemleri
`/api/access-codes` altındadır; her alıcı ve erişim kodu işleminde sahiplik JWT
üzerinden denetlenir. `code_hash` API yanıtlarında döndürülmez.

Uygulama, bulunamayan kaynaklar için `404`, kimlik doğrulama gerektiren isteklerde
geçersiz veya eksik JWT için `401` yanıtı döndürür.
