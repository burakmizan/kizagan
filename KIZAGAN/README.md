# KIZAGAN 🇹🇷

**KIZAGAN** (named after the Turkic God of War) is a high-performance, asynchronous API security testing tool designed for authorized security professionals.

![KIZAGAN CLI Concept](https://placeholder.com/kizagan-banner.png)

## ⚠️ Disclaimer / Yasal Uyarı

> **WARNING:** This tool is for **authorized security testing only**. The developer assumes **no liability** for misuse. accessing or attacking systems without explicit permission is illegal.

> **UYARI:** Bu araç yalnızca **yetkili güvenlik testleri** (authorized testing) ve eğitim amaçlı geliştirilmiştir. İzinsiz sistemlerde kullanımı yasa dışıdır ve geliştirici hiçbir sorumluluk kabul etmez.

## 🚀 Features (Planned)

- **High Performance:** Built with `asyncio` and `aiohttp` for speed.
- **Modular:** Plugin-based architecture for easy extension.
- **Aggressive Scanning:**
    - SQL Injection Scanner
    - IDOR / BOLA Testing
    - Rate Limit / Throttling Tester
    - Sensitive Data Exposure Scanner
- **Report Generation:** HTML and JSON reports.

## 🛠️ Installation

1.  Clone the repository:
    ```bash
    git clone https://github.com/your-username/KIZAGAN.git
    cd KIZAGAN
    ```

2.  Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```

3.  Run the tool:
    ```bash
    python main.py
    ```

## 🏗️ Architecture

- **Core:** Configuration, utilities, and request wrappers.
- **Modules:** Individual attack vectors (SQLi, IDOR, etc.) implementations.
- **Payloads:** Wordlists and attack patterns.

## 🤝 Contributing

Contributions are welcome! Please read the contribution guidelines first.

## 📜 License

MIT License
