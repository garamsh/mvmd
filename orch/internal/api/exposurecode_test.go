package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/mvmd/orch/internal/exposures"
	"github.com/garamsh/mvmd/orch/internal/inventory"
)

func TestAHeldAddressIsAnsweredWithItsCode(t *testing.T) {
	w := httptest.NewRecorder()
	writeError(w, httptest.NewRequest(http.MethodPut, "/v1/proxy-exposures/a", nil),
		fmt.Errorf("%w: address 192.168.0.80 is %w", inventory.ErrConflict, exposures.ErrAddressHeld))
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.JSONEq(t, `{"error":"`+inventory.ErrConflict.Error()+`: address 192.168.0.80 is held","code":"address-held"}`, w.Body.String())
}
