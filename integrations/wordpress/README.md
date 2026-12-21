# WordPress + Contact Form 7

1. Install Contact Form 7. Copy this directory into `wp-content/plugins/bollwark-cf7`.
2. In `wp-config.php` add these settings above the line that loads WordPress. Replace 123 with the **numeric post ID** from the contact form edit URL. Supply the site secret in the PHP process environment.
   ```php
   define('BOLLWARK_FORM_ID', 123);
   define('BOLLWARK_SITE_KEY', 'PUBLIC_SITE_KEY');
   define('BOLLWARK_SECRET_KEY', getenv('BOLLWARK_SECRET_KEY'));
   ```
3. Activate **Bollwark for Contact Form 7**. The plugin appends one widget to that form and checks the token through the [CF7 spam filter](https://github.com/rocklobster-in/contact-form-7/blob/master/modules/recaptcha/recaptcha.php). Existing spam decisions stand. A missing token, bad proof or unavailable verifier prevents mail.
4. Send a staging message. Check the decision in Bollwark. Try another submission after the [AJAX completion event](https://contactform7.com/dom-events/) to confirm a fresh token. Check an unrelated form is unchanged.

This example targets hosted Bollwark. For self-hosting change both API origins in the plugin. Avoid loading an additional widget script on the page.
