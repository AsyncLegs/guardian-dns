use leptos::prelude::*;

#[derive(Clone, Debug)]
pub struct ChartBucket {
    pub label: String,
    pub total: u64,
    pub blocked: u64,
}

#[component]
pub fn BarChart(
    data: ReadSignal<Vec<ChartBucket>>,
) -> impl IntoView {
    view! {
        <div>
            <div class="legend">
                <span><span class="legend-dot" style="background:#3b82f6"></span>"Total"</span>
                <span><span class="legend-dot" style="background:#ef4444"></span>"Blocked"</span>
            </div>
            <div class="bar-chart">
                {move || {
                    let buckets = data.get();
                    let max_val = buckets.iter().map(|b| b.total).max().unwrap_or(1).max(1);
                    buckets.iter().map(|b| {
                        let total_h = ((b.total as f64 / max_val as f64) * 100.0).max(1.0) as u32;
                        let blocked_h = if b.total > 0 {
                            ((b.blocked as f64 / max_val as f64) * 100.0) as u32
                        } else { 0 };
                        let title = format!("{} total, {} blocked", b.total, b.blocked);
                        view! {
                            <div class="bar" title={title}>
                                <div class="bar-total" style={format!("height:{}%", total_h)}></div>
                                <div class="bar-blocked" style={format!("height:{}%", blocked_h)}></div>
                            </div>
                        }
                    }).collect::<Vec<_>>()
                }}
            </div>
            <div class="bar-labels">
                {move || {
                    data.get().iter().map(|b| {
                        view! { <span>{b.label.clone()}</span> }
                    }).collect::<Vec<_>>()
                }}
            </div>
        </div>
    }
}
