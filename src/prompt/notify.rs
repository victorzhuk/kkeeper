use std::collections::HashMap;

use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;
use zbus::wire::Variant;

use crate::kernel::{ApprovalRequest, BoxFuture, PromptResult, Prompter};
use crate::prompt::format_approval_summary;

pub struct DbusNotifyPrompter {
    id: String,
    bus_address: Option<String>,
}

impl DbusNotifyPrompter {
    pub fn session(id: String) -> Self {
        Self {
            id,
            bus_address: None,
        }
    }

    pub fn with_bus_address(id: String, bus_address: String) -> Self {
        Self {
            id,
            bus_address: Some(bus_address),
        }
    }

    async fn connect(&self) -> Result<zbus::Connection, zbus::Error> {
        let builder = match &self.bus_address {
            Some(addr) => zbus::connection::Builder::address(addr.as_str()),
            None => zbus::connection::Builder::session(),
        };
        builder.build().await
    }

    pub fn parse_action(action_key: &str) -> PromptResult {
        match action_key {
            "once" => PromptResult::AllowOnce,
            "ttl_15m" => PromptResult::AllowTtl(900),
            "ttl_1h" => PromptResult::AllowTtl(3600),
            _ => PromptResult::Deny,
        }
    }
}

impl Prompter for DbusNotifyPrompter {
    fn id(&self) -> &str {
        &self.id
    }

    fn is_modal(&self) -> bool {
        false
    }

    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        let req = req.clone();
        Box::pin(async move {
            let Ok(cnx) = self.connect().await else {
                return PromptResult::Unavailable;
            };
            let Ok(proxy) = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(&cnx)
                .destination("org.freedesktop.Notifications")
                .path("/org/freedesktop/Notifications")
                .interface("org.freedesktop.Notifications")
                .build()
                .await
            else {
                return PromptResult::Unavailable;
            };

            let Ok(mut action_stream) = proxy.receive_signal("ActionInvoked").await else {
                return PromptResult::Unavailable;
            };
            let Ok(mut closed_stream) = proxy.receive_signal("NotificationClosed").await else {
                return PromptResult::Unavailable;
            };

            let summary = "kkeeper approval";
            let body = format_approval_summary(&req, true);
            let actions = vec![
                "deny",
                "Deny",
                "once",
                "Allow once",
                "ttl_15m",
                "Allow 15m",
                "ttl_1h",
                "Allow 1h",
            ];
            let hints: HashMap<&str, Variant<'_>> = HashMap::new();
            let timeout_ms: i32 = (req.timeout_secs.min(i32::MAX as u64 / 1000) * 1000) as i32;

            let Ok(reply) = proxy
                .call_method(
                    "Notify",
                    &(
                        "kkeeper",
                        0u32,
                        "",
                        summary,
                        body.as_str(),
                        actions,
                        hints,
                        timeout_ms,
                    ),
                )
                .await
            else {
                return PromptResult::Unavailable;
            };
            let Ok(notif_id) = reply.body().deserialize::<u32>() else {
                return PromptResult::Error("invalid Notify reply".into());
            };

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = proxy.call_method("CloseNotification", &(notif_id)).await;
                        return PromptResult::Cancelled;
                    }
                    msg = action_stream.next() => {
                        let Some(msg) = msg else { return PromptResult::Deny; };
                        if let Ok((id, key)) = msg.body().deserialize::<(u32, String)>()
                            && id == notif_id
                        {
                            return Self::parse_action(&key);
                        }
                    }
                    msg = closed_stream.next() => {
                        let Some(msg) = msg else { return PromptResult::Deny; };
                        if let Ok((id, _reason)) = msg.body().deserialize::<(u32, u32)>()
                            && id == notif_id
                        {
                            return PromptResult::Deny;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::DbusNotifyPrompter;
    use crate::kernel::{PromptResult, Prompter};

    #[test]
    fn maps_notification_action_keys() {
        assert_eq!(
            DbusNotifyPrompter::parse_action("once"),
            PromptResult::AllowOnce
        );
        assert_eq!(
            DbusNotifyPrompter::parse_action("ttl_15m"),
            PromptResult::AllowTtl(900)
        );
        assert_eq!(
            DbusNotifyPrompter::parse_action("ttl_1h"),
            PromptResult::AllowTtl(3600)
        );
        assert_eq!(DbusNotifyPrompter::parse_action("deny"), PromptResult::Deny);
        assert_eq!(
            DbusNotifyPrompter::parse_action("unknown"),
            PromptResult::Deny
        );
    }

    #[tokio::test]
    async fn absent_bus_returns_unavailable() {
        let p = DbusNotifyPrompter::with_bus_address(
            "dbus-notify".into(),
            "unix:path=/nonexistent/kkeeper-notify-test.sock".into(),
        );
        let req = crate::kernel::ApprovalRequest {
            approval_id: "1".into(),
            agent: "codex".into(),
            project: None,
            action: crate::kernel::Action::Inject,
            targets: vec![],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 5,
            session_id: None,
            elicitation_handle: None,
        };
        assert_eq!(
            p.prompt(&req, tokio_util::sync::CancellationToken::new())
                .await,
            PromptResult::Unavailable
        );
    }

    #[tokio::test]
    async fn mock_notifications_handles_close_and_cancel() {
        use std::process::Stdio;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::process::Command;
        use zbus::object_server::SignalEmitter;

        #[derive(Default)]
        struct NotifyState {
            closed_ids: Vec<u32>,
            emit_closed: bool,
        }

        struct MockNotifications {
            state: Arc<Mutex<NotifyState>>,
        }

        #[zbus::interface(name = "org.freedesktop.Notifications")]
        impl MockNotifications {
            #[allow(clippy::too_many_arguments)]
            async fn notify(
                &self,
                #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
                _app_name: &str,
                _replaces_id: u32,
                _app_icon: &str,
                _summary: &str,
                _body: &str,
                _actions: Vec<&str>,
                _hints: std::collections::HashMap<&str, zbus::wire::Variant<'_>>,
                _expire_timeout: i32,
            ) -> u32 {
                let emit_closed = self.state.lock().unwrap().emit_closed;
                if emit_closed {
                    let emitter = emitter.to_owned();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = Self::notification_closed(&emitter, 42, 2).await;
                    });
                }
                42
            }

            async fn close_notification(&self, id: u32) {
                self.state.lock().unwrap().closed_ids.push(id);
            }

            #[zbus(signal)]
            async fn notification_closed(
                emitter: &SignalEmitter<'_>,
                id: u32,
                reason: u32,
            ) -> zbus::Result<()>;
        }

        let mut bus_child = Command::new("dbus-run-session")
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg("printf '%s\\n' \"$DBUS_SESSION_BUS_ADDRESS\"; read _")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("dbus-run-session required");
        let _stdin = bus_child.stdin.take().unwrap();
        let stdout = bus_child.stdout.take().unwrap();
        let address = BufReader::new(stdout)
            .lines()
            .next_line()
            .await
            .unwrap()
            .unwrap();

        let state = Arc::new(Mutex::new(NotifyState {
            closed_ids: Vec::new(),
            emit_closed: true,
        }));
        let _conn = zbus::connection::Builder::address(address.as_str())
            .name("org.freedesktop.Notifications")
            .serve_at(
                "/org/freedesktop/Notifications",
                MockNotifications {
                    state: Arc::clone(&state),
                },
            )
            .build()
            .await
            .unwrap();

        let p = super::DbusNotifyPrompter::with_bus_address("dbus-notify".into(), address);
        let req = crate::kernel::ApprovalRequest {
            approval_id: "1".into(),
            agent: "codex".into(),
            project: None,
            action: crate::kernel::Action::Inject,
            targets: vec![],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 5,
            session_id: None,
            elicitation_handle: None,
        };
        assert_eq!(
            p.prompt(&req, tokio_util::sync::CancellationToken::new())
                .await,
            PromptResult::Deny
        );

        state.lock().unwrap().emit_closed = false;
        let tok = tokio_util::sync::CancellationToken::new();
        let t2 = tok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            t2.cancel();
        });
        assert_eq!(p.prompt(&req, tok).await, PromptResult::Cancelled);
        assert_eq!(state.lock().unwrap().closed_ids, vec![42]);
    }
}
