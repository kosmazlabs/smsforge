// Package contacts implements bounded-memory contact import primitives.
//
// CSV records are limited before parsing and processed one at a time. Multiline
// quoted CSV fields are intentionally rejected: accepting them would defeat the
// physical-record memory bound. XLSX uses the reviewed StreamingWorkbookOpener,
// which bounds the compressed archive, expanded entries, XML depth, shared
// strings, rows, columns, fields, and records before yielding one row at a time.
// Raw MSISDN/name/custom values are transient row values and must be encrypted by
// the Sink. They are never included in errors, logs, or error reports.
package contacts
