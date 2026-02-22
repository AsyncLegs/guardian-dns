use leptos::prelude::*;
use leptos::task::spawn_local;

#[derive(Clone, Debug)]
pub enum ToastKind {
    Success,
    Error,
    Info,
}

#[derive(Clone, Debug)]
pub struct ToastMessage {
    pub text: String,
    pub kind: ToastKind,
    pub id: u64,
}

/// Global toast signal provided via context.
#[derive(Clone, Copy)]
pub struct ToastSignal {
    pub messages: ReadSignal<Vec<ToastMessage>>,
    pub set_messages: WriteSignal<Vec<ToastMessage>>,
    pub next_id: ReadSignal<u64>,
    pub set_next_id: WriteSignal<u64>,
}

pub fn provide_toast_context() {
    let (messages, set_messages) = signal(Vec::<ToastMessage>::new());
    let (next_id, set_next_id) = signal(0u64);
    provide_context(ToastSignal {
        messages,
        set_messages,
        next_id,
        set_next_id,
    });
}

pub fn show_toast(msg: String, kind: ToastKind) {
    if let Some(ctx) = use_context::<ToastSignal>() {
        let id = ctx.next_id.get_untracked();
        ctx.set_next_id.set(id + 1);
        let toast = ToastMessage {
            text: msg,
            kind,
            id,
        };
        ctx.set_messages.update(|msgs| msgs.push(toast));

        // Auto-dismiss after 3 seconds
        let set_messages = ctx.set_messages;
        spawn_local(async move {
            gloo_timers::future::sleep(std::time::Duration::from_secs(3)).await;
            set_messages.update(|msgs| msgs.retain(|m| m.id != id));
        });
    }
}

#[component]
pub fn ToastContainer() -> impl IntoView {
    let ctx = use_context::<ToastSignal>();

    view! {
        <div class="toast-container">
            {move || {
                ctx.map(|ctx| {
                    ctx.messages.get().into_iter().map(|t| {
                        let class = match t.kind {
                            ToastKind::Success => "toast success",
                            ToastKind::Error => "toast error",
                            ToastKind::Info => "toast info",
                        };
                        view! { <div class=class>{t.text}</div> }
                    }).collect::<Vec<_>>()
                })
            }}
        </div>
    }
}
