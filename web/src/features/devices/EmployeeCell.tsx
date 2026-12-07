/** Name with the employee ID below it, or "Not assigned". */
export function EmployeeCell({ name, employeeId }: { name?: string | null; employeeId?: string | null }) {
  if (!name && !employeeId) {
    return <span className="text-muted-foreground">Not assigned</span>;
  }
  return (
    <div>
      <div>{name || <span className="text-muted-foreground">No name</span>}</div>
      {employeeId ? <div className="ident text-muted-foreground text-xs">ID {employeeId}</div> : null}
    </div>
  );
}
