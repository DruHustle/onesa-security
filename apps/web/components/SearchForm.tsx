// A plain GET search, so results are shareable and work without JavaScript.
export function SearchForm({action, label, q, view, placeholder}: {action: string; label: string; q: string; view?: string; placeholder: string}) {
  const id = `search-${action.replace(/\W/g, "")}`;
  const clear = view ? `${action}?view=${encodeURIComponent(view)}` : action;
  return <form role="search" method="get" action={action} className="search-form">
    <label htmlFor={id}>{label}</label>
    <div className="search-row">
      <input id={id} type="search" name="q" defaultValue={q} maxLength={100} placeholder={placeholder} className="search-input"/>
      {view && <input type="hidden" name="view" value={view}/>}
      <button type="submit" className="secondary">Search</button>
      {q && <a className="inline-action" href={clear}>Clear</a>}
    </div>
  </form>;
}
