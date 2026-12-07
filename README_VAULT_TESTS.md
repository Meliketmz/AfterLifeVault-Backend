# Şifreli kasa doğrulaması

`requirements-test.txt` bağımlılıklarına ek olarak test ortamında
`pytest` ve HTTPS provası için `cryptography` kullanılır.
Üretim bağımlılıkları ve ortam değişkenleri bu prova için değiştirilmez.

1. Yalnızca yerelde erişilen, boş ve geçici bir PostgreSQL sunucusunda
   `afterlife_auth_test` veritabanı oluşturun. Test bağlantısını
   `AFTERLIFE_TEST_DATABASE_URL` olarak verin. Testler döngü adresi
   `127.0.0.1` ve bu veritabanı adı dışında bağlantı kabul etmez.
2. Bu depoda `python -B -m pytest -q -p no:cacheprovider` çalıştırın.
3. HTTPS provası için bu depoyu Python modül yoluna ekleyin ve boş,
   erişimi sınırlı bir geçici klasörle
   `python -B tests/vault_https_harness.py <geçici-klasör>` çalıştırın.
   Erişim günlüğü kapalı test uygulaması geçici bir sertifika ile
   döngü adresinde dinler.
4. Android JVM provası için `AFTERLIFE_VAULT_HTTPS_FIXTURE` değişkenini
   üretilen `fixture-ready.json` dosyasına yöneltin ve
   `gradlew.bat testDebugUnitTest` çalıştırın.
5. Cihaz ekran provası için ayrı uygulama kimliği ve geçici debug
   ağ yapılandırması kullanın. JVM provasında kullanılan geçici
   sertifikayı yalnızca test uygulamasına güvenilir olarak ekleyin.
   Yerel TLS portunu ADB reverse ile eşleyin. Debug derlemesinde
   `-PafterlifeVaultRecoveryTestEnabled=true` ve döngü adresli
   `afterlifeDevApiBaseUrl` kullanın. `VaultRecoveryUiDeviceTest`
   sınıfının `createsConfirmsEditsAndReopensThroughScreens` metoduna
   üçüncü sentetik hesabı `vaultEmail` ve `vaultPassword` argümanlarıyla
   verin. Sentetik kurtarma kodunu yalnızca test paketinin yedekleme dışı
   dizininden, çıktıya yazmadan alın. Sadece ayrı test paketinin verisini
   `adb shell pm clear` ile sıfırlayın. Ardından
   `recoversAfterAppDataResetAndIsolatesSecondAccount` metoduna aynı
   hesabı, `vaultCode` değerini ve dördüncü hesabı `otherVaultEmail` ile
   `otherVaultPassword` olarak verin.
   FAZ 5 alıcı açılımı provasında harness'i `AFTERLIFE_RELEASE_FIXTURE=1`
   ile başlatın. `releasesOnlyPreparedTextToBoundRecipientAfterBothApprovals`
   testi için `-PafterlifePeopleAuditTestEnabled=true`,
   `-PafterlifeVaultRecoveryTestEnabled=true` ve yerel HTTPS adresini kullanın.
   `releaseGuard`, `releaseInvite`, `releaseOtherInvite`, `releaseRecipient`,
   `releaseCertificate` (Base64 sertifika), `peopleEmail` ve `peoplePassword`
   runner argümanlarını yalnızca `fixture-ready.json` içindeki sentetik
   fixture'dan sağlayın. Harness portunu ADB reverse ile eşleyin. Test sertifikası
   yalnızca instrumentation süresince güvenilir olur ve test sonunda sıfırlanır.
   Aynı `releasesOnlyPreparedTextToBoundRecipientAfterBothApprovals` testi sentetik
   PDF/JPEG/MP4 dosyalarını şifreli chunk’larla yükler, alıcı zarflarını hazırlar ve
   onaylardan sonra gerçek Android Keystore anahtarıyla açar. Android dosya seçimi
   signature/uzantı/boyut kontrolünü ayrı doğrulamak için
   `VaultFileSelectionDeviceTest` de çalıştırın. Bu testlerde gerçek dosya veya
   gerçek e-posta kullanılmaz.
6. Provadan sonra test sunucusunu ve geçici veritabanını durdurun.
   Sadece provaya ait uygulamayı, ADB eşlemesini ve geçici klasörü silin.
   Sertifika özel anahtarını ve sentetik hesap dosyasını çıktı veya
   kaynak deposu olarak paylaşmayın.

Yedekten dönüş testi, yalnızca `alv-recovery-pg-<12 hex>` adlı ve
`afterlife.backup-test=disposable` etiketiyle başlatılan bir test PostgreSQL
konteynerinde çalışır. Bu konteyner adını `AFTERLIFE_BACKUP_TEST_CONTAINER`
olarak verin. Test, migration öncesi ve sonrası yedekleri ayrı veritabanlarına
yükler. Kontroller eski satırları, şifreli zarfları ve son yedekte bulunmayan
silinmiş emanetleri kapsar.
