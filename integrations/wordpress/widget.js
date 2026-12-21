(() => {
    const script = document.createElement("script");
    script.src = "https://api.bollwark.eu/v1/widget.js";
    script.setAttribute("data-bollwark-only", "");
    document.head.appendChild(script);

    document.addEventListener("wpcf7submit", event => {
        const mount = event.target.querySelector("[data-bollwark-sitekey]");
        if (mount) window.Bollwark?.reset(mount);
    });
})();
