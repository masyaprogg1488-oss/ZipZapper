import re

with open('templates/index.html', 'r') as f:
    content = f.read()

fallback_script = """let _nobleFallbackEnabled = false;
        async function checkEcdhSupport() {
            try {
                const testKey = new Uint8Array([4, 114, 151, 80, 203, 107, 39, 44, 46, 219, 137, 240, 169, 110, 194, 219, 41, 108, 12, 19, 194, 46, 172, 80, 217, 19, 215, 60, 6, 126, 42, 60, 89, 40, 20, 212, 107, 43, 64, 44, 143, 192, 191, 196, 68, 237, 138, 252, 115, 87, 85, 30, 14, 53, 209, 128, 48, 14, 146, 233, 91, 149, 14, 76, 214]);
                await crypto.subtle.importKey('raw', testKey, {name:'ECDH', namedCurve:'P-256'}, false, ['deriveBits']);
                return true;
            } catch (e) {
                return false;
            }
        }
        checkEcdhSupport().then(supported => {
            if (!supported) {
                _nobleFallbackEnabled = true;
                const s = document.createElement('script');
                s.src = 'https://unpkg.com/@noble/curves/dist/index.js';
                document.head.appendChild(s);
            }
        });"""

content = content.replace(fallback_script, "")

with open('templates/index.html', 'w') as f:
    f.write(content)
