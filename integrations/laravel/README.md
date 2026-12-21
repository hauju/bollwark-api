# Laravel + Blade

1. Set `BOLLWARK_SITE_KEY` and `BOLLWARK_SECRET_KEY` in your server environment. Copy `bollwark.php` to `config/` and refresh any cached configuration.
2. Copy `contact.blade.php` into `resources/views/` and `contact.php` into `routes/`. Add `require __DIR__.'/contact.php';` to `routes/web.php`. If you already have a contact route, adapt its handler instead of registering another.
3. Open `/contact` on an allowed origin. Verify and submit a message. The example returns **Verified** without sending mail. Wire delivery after that check. Try a missing token and confirm it returns to the form.

Keep CSRF enabled. The [Laravel HTTP client](https://laravel.com/docs/12.x/http-client) sends only the opaque token. Replace both API origins for self-hosting.
