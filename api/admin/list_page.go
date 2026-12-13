package admin

import (
	"net/http"
	"strconv"
)

const (
	// defaultListLimit is the page size for the client and token lists when
	// the caller omits limit (or sends 0 or less, as before).
	defaultListLimit = 50
	// maxListLimit caps the page size of the client and token lists. The
	// service allocates a slice of this capacity, so an unbounded value
	// lets one request exhaust memory and kill the process.
	maxListLimit = 500
)

// parseListPage reads limit and offset for the client and token lists.
// A missing, non-numeric or non-positive limit keeps the old default; a limit
// above maxListLimit or a negative or non-numeric offset is a 400.
func parseListPage(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	q := r.URL.Query()
	limit, _ = strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		writeAdminError(w, http.StatusBadRequest, "limit must be 1..500")
		return 0, 0, false
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeAdminError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}
