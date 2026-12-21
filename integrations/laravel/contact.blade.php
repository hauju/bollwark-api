<form action="/contact" method="post">
    @csrf
    <label>Message <textarea name="message" required>{{ old('message') }}</textarea></label>
    @error('message') <p role="alert">{{ $message }}</p> @enderror
    <div data-bollwark-sitekey="{{ config('bollwark.site') }}"></div>
    @error('captcha-token') <p role="alert">{{ $message }}</p> @enderror
    <button>Send</button>
</form>
<script src="https://api.bollwark.eu/v1/widget.js" data-bollwark-only defer></script>
