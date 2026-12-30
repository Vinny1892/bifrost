# 🕊️ Bifrost

**Bifrost** is a privacy-focused, high-performance file-sharing application built with **Rust**, **Dioxus 0.7**, and **Axum**. It prioritizes direct Peer-to-Peer (P2P) transfers via WebRTC while providing a robust server-side upload/download fallback.

---

## 📚 Documentation Index

For detailed guides, please refer to the specialized documentation in the `docs/` folder:

- **🚀 [Onboarding Guide](docs/ONBOARDING.md)**: Setup, project structure, and your first task.
- **🏗️ [Architectural Deep-Dive](docs/ARCH_DEEP_DIVE.md)**: Signaling flow, P2P chunking protocol, and system design.
- **🐳 [Deployment Guide](docs/DEPLOYMENT.md)**: Docker configurations (Standard vs. Standalone) and VPS setup.

---

## 🏗️ Architecture at a Glance

Bifrost operates on a hybrid model, balancing the immediacy of P2P with the persistence of server-side storage.

```mermaid
flowchart TD
    subgraph "Client (Browser/WASM)"
        UI["Dioxus UI"]
        RTC["WebRTC JS"]
    end

    subgraph "Server (Axum)"
        API["Axum Router"]
        SF["Server Functions"]
        SIG["Signaling Relay"]
    end

    subgraph "Persistence"
        DB[("SQLite")]
        STOR[["Storage"]]
    end

    UI -- "Server Fn Calls" --> SF
    UI -- "WebSocket" --> SIG
    SF -- "Metadata" --> DB
    API -- "Streaming" --> STOR
    RTC -- "P2P (DataChannel)" --> RTC

    %% Styles
    style UI fill:#2d333b,stroke:#6d5dfc,color:#e6edf3
    style RTC fill:#2d333b,stroke:#6d5dfc,color:#e6edf3
    style API fill:#2d333b,stroke:#6d5dfc,color:#e6edf3
    style DB fill:#161b22,stroke:#30363d,color:#e6edf3
    style STOR fill:#161b22,stroke:#30363d,color:#e6edf3
```

---

## 🧪 Quick Start

Production: see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

```bash
# Install Dioxus CLI
cargo install dioxus-cli --version 0.7.10 --locked

# Run in development mode (hot-reload)
dx serve --platform web
```

---

## 🗺️ Roadmap

- [x] S3-compatible storage backend (AWS S3, Cloudflare R2, MinIO).
- [x] Server-enforced authentication (HttpOnly session cookie), user management, quotas.
- [x] TURN relay for P2P (Cloudflare Realtime TURN or coturn).
- [ ] **V2**: FIDO2/WebAuthn Authentication.
- [ ] **V3**: Full Client-side encryption (E2EE) for server-side uploads.

---

Built with ❤️ using [Dioxus](https://dioxuslabs.com).
