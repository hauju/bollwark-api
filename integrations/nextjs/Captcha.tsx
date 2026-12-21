"use client";

import { useEffect, useRef } from "react";

declare global {
    interface Window {
        Bollwark?: {
            scan(): void;
            reset(target: Element): void;
            remove(target: Element): void;
            token(target: Element): Promise<{ ok: true; token: string } | { ok: false; reason: string }>;
        };
    }
}

export function Captcha({ siteKey }: { siteKey: string }) {
    const mount = useRef<HTMLDivElement>(null);
    useEffect(() => {
        const node = mount.current!;
        if (window.Bollwark) {
            window.Bollwark.scan();
        } else if (!document.querySelector("script[data-bollwark-only]")) {
            const script = document.createElement("script");
            script.src = "https://api.bollwark.eu/v1/widget.js";
            script.setAttribute("data-bollwark-only", "");
            script.onerror = () => script.remove();
            document.head.appendChild(script);
        }
        return () => window.Bollwark?.remove(node);
    }, [siteKey]);
    return <div ref={mount} data-bollwark-sitekey={siteKey} />;
}
