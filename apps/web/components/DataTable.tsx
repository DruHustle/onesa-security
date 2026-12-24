// The one table used by every list. On a phone each row becomes a labelled card instead of a
// cut-off grid; the explicit roles keep it a table for screen readers when CSS changes the layout.
export type DataRow = {key: string; cells: React.ReactNode[]};

export function DataTable({label, columns, rows}: {label: string; columns: readonly string[]; rows: DataRow[]}) {
  return <div className="table-wrap" tabIndex={0} role="region" aria-label={label}>
    <table role="table">
      <thead role="rowgroup"><tr role="row">{columns.map(name => <th key={name} role="columnheader" scope="col">{name}</th>)}</tr></thead>
      <tbody role="rowgroup">{rows.map(row => <tr key={row.key} role="row">{row.cells.map((cell, i) =>
        <td key={columns[i]} role="cell" data-label={columns[i]}><div>{cell}</div></td>)}</tr>)}</tbody>
    </table>
  </div>;
}
