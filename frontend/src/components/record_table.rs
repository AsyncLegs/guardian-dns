use leptos::prelude::*;

/// A row of string values for a table.
#[derive(Clone, Debug)]
pub struct TableRow {
    pub id: String,
    pub cells: Vec<String>,
}

#[component]
pub fn RecordTable(
    #[prop(into)] title: String,
    #[prop(into)] headers: Vec<String>,
    rows: ReadSignal<Vec<TableRow>>,
    #[prop(into)] on_remove: Callback<String>,
    /// Slot for add form
    children: Children,
) -> impl IntoView {
    let col_count = headers.len() + 1;
    view! {
        <div class="section">
            <h2>{title}</h2>
            {children()}
            <table>
                <thead>
                    <tr>
                        {headers.iter().map(|h| view! { <th>{h.clone()}</th> }).collect::<Vec<_>>()}
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    {move || {
                        let data = rows.get();
                        if data.is_empty() {
                            vec![view! {
                                <tr><td colspan={col_count.to_string()} class="empty">"No records"</td></tr>
                            }.into_any()]
                        } else {
                            data.into_iter().map(|row| {
                                let row_id = row.id.clone();
                                let on_rm = on_remove;
                                view! {
                                    <tr>
                                        {row.cells.iter().map(|c| view! { <td>{c.clone()}</td> }).collect::<Vec<_>>()}
                                        <td>
                                            <button class="btn btn-sm btn-danger" on:click=move |_| on_rm.run(row_id.clone())>"Remove"</button>
                                        </td>
                                    </tr>
                                }.into_any()
                            }).collect::<Vec<_>>()
                        }
                    }}
                </tbody>
            </table>
        </div>
    }
}
