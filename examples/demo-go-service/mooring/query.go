package mooring

// SQL for a database adapter; the standard-stream demo needs no driver.
const ReservedSQL = `SELECT COALESCE(SUM(units), 0) AS reserved_units
FROM mooring_slot WHERE shift_name = ?`
