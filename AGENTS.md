# AGENTS.md — p2p-git-node

Repositorio Git descentralizado P2P en Rust (sin servidores centrales ni autoridad única). CLI-first con demonio local y app de escritorio opcional futura.

## 1. Arquitectura (estricta)
- **Workspace hexagonal (monolito modular):**
  - `crates/domain`: núcleo puro (identidad, `RepoId`, `PolicyDocument`, firmas `Ed25519`, reglas de concilio). **Prohibido** depender de red, Git, disco, `tokio`, `libp2p` o UI.
  - `crates/ports`: *traits* asíncronos (`GitStorePort`, `P2pNetworkPort`, `StateStorePort`, `EventEmitterPort`).
  - `crates/application`: casos de uso que orquestan `domain` + `ports`.
  - `crates/adapter-*`: implementaciones concretas (`git`, `p2p`, `store`).
  - `crates/ipc-protocol`: contratos tipados entre `bins/cli`, `bins/daemon` y futura UI.
  - `bins/daemon` y `bins/cli`: composición y entrada. La CLI es la interfaz principal.
- **Separación de proyectos:** el recolector comunitario de grafos vive en otro repositorio. No acoplar el núcleo a índices ni grafos externos.

## 2. Invariantes de seguridad y red
- **`RepoId` inmutable:** se deriva únicamente del *hash* del documento de identidad inicial (`RepoIdentityDoc`), nunca de nombres, URLs, IPs ni la clave de un solo mantenedor.
- **DHT solo para localización:** `libp2p` DHT sirve para encontrar proveedores/anuncios, **nunca** como fuente de verdad de ramas, historial ni permisos.
- **Criptografía y concilio:**
  - Todo cambio de política (`PolicyDocument`) y actualización de rama protegida (`SignedRefUpdate`) se verifica localmente contra firmas `Ed25519` sobre serialización canónica.
  - Políticas encadenadas por `prev_policy_hash` con versión consecutiva (`v1`, `v2`...).
  - Validar roles (`Owner`, `Maintainer`, `Contributor`), umbrales (*k-of-n*) y rechazar firmantes duplicados o no autorizados.
- **Identidad de usuarios:** las claves públicas son la única autoridad; alias/perfiles firmados son solo informativos. Mantener compatibilidad con cadenas de eventos de identidad (`previous_hash`) y suspender operaciones sensibles ante bifurcaciones sin resolver.
- **Réplica != autoridad:** cualquier nodo puede replicar objetos para resistir bajas, pero cada nodo valida localmente qué firmas y políticas acepta.
- **Privacidad futura (Tor):** usar `TransportProfile` en `P2pNetworkPort` para no mezclar tráfico/anuncios de repos estándar con futuros perfiles aislados. No filtrar metadatos privados en DHT pública.

## 3. Reglas de código en Rust
- Sin `unwrap()` ni `expect()` en rutas de producción; propagar errores tipados (`thiserror`).
- Sin bloques `unsafe` salvo justificación explícita y aprobada.
- Mantener `Send + Sync` en *traits* de `crates/ports`.
- Cambios acotados al módulo/crate pedido; no inventar requisitos ni refactors fuera de alcance.
- Marcar dependencias o decisiones pendientes con `TODO:` explícito en vez de asumir comportamientos de red o seguridad.

## 4. Flujo de trabajo para agentes
- **Implementación (`agy`):** trabajar un módulo/archivo por turno, usar modo plan para cambios multi-archivo y escribir pruebas unitarias para casos válidos y de rechazo (firma inválida, quórum insuficiente, cadena rota, firmante duplicado).
- **Auditoría (Codex):** revisar solo el `git diff` o archivos modificados enfocándose en *bypasses* de política/quórum, errores de serialización canónica, condiciones de carrera, fugas de metadatos y violaciones hexagonales.
- **Verificación obligatoria antes de cerrar tarea:**
  - `cargo check --workspace`
  - `cargo test --workspace` (o `-p <crate>` si el cambio es aislado)
  - `cargo clippy --workspace --all-targets`
