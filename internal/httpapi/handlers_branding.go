package httpapi

import (
	"bytes"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/store"
)

const (
	maxBrandingLogoBytes    = 2 << 20 // 2 MiB image
	maxBrandingRequestBytes = maxBrandingLogoBytes + (1 << 20)
	maxBrandingLogoDim      = 4096
)

func brandingWithURL(b model.Branding) model.Branding {
	if b.HasLogo {
		v := b.UpdatedAt.UnixNano()
		if b.UpdatedAt.IsZero() {
			v = time.Now().UnixNano()
		}
		b.LogoURL = "/api/branding/logo?v=" + strconv.FormatInt(v, 10)
	}
	return b
}

// getBranding is public so the login screen and static UI can render the logo.
func (s *Server) getBranding(w http.ResponseWriter, r *http.Request) {
	b, err := s.store.GetBranding(r.Context())
	if err != nil {
		s.storeErr(w, err, "branding")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, brandingWithURL(b))
}

// getBrandingLogo serves the uploaded logo image (public, same-origin).
func (s *Server) getBrandingLogo(w http.ResponseWriter, r *http.Request) {
	data, mime, err := s.store.GetBrandingLogo(r.Context())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "no logo uploaded", nil)
			return
		}
		s.storeErr(w, err, "branding logo")
		return
	}
	if len(data) == 0 {
		writeErr(w, http.StatusNotFound, "not_found", "no logo uploaded", nil)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

type brandingUpdateRequest struct {
	OrgName *string `json:"org_name"`
}

func (s *Server) updateBranding(w http.ResponseWriter, r *http.Request) {
	var req brandingUpdateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.OrgName == nil {
		writeValidation(w, "org_name is required")
		return
	}
	name := strings.TrimSpace(*req.OrgName)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		writeValidation(w, "org_name must be 1-120 characters")
		return
	}
	b, err := s.store.UpdateBrandingOrg(r.Context(), name, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "branding")
		return
	}
	writeJSON(w, http.StatusOK, brandingWithURL(b))
}

func sanitizeLogoFilename(raw, mime string) string {
	name := strings.ReplaceAll(raw, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." {
		if mime == "image/jpeg" {
			return "logo.jpg"
		}
		return "logo.png"
	}
	if runes := []rune(name); len(runes) > 160 {
		name = string(runes[:160])
	}
	return name
}

func (s *Server) uploadBrandingLogo(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBrandingRequestBytes)
	if err := r.ParseMultipartForm(maxBrandingLogoBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "logo must be 2 MB or smaller", nil)
			return
		}
		writeValidation(w, "logo must be sent as multipart/form-data with a 'file' field")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeValidation(w, "logo file is required in multipart field 'file'")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBrandingLogoBytes+1))
	if err != nil {
		writeValidation(w, "could not read the uploaded file")
		return
	}
	if len(data) == 0 {
		writeValidation(w, "logo file is empty")
		return
	}
	if len(data) > maxBrandingLogoBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "logo must be 2 MB or smaller", nil)
		return
	}
	ct := http.DetectContentType(data)
	if ct != "image/png" && ct != "image/jpeg" {
		writeValidation(w, "logo must be a PNG or JPEG image")
		return
	}
	cfg, imgFormat, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (imgFormat != "png" && imgFormat != "jpeg") {
		writeValidation(w, "logo must be a valid PNG or JPEG image")
		return
	}
	if cfg.Width < 1 || cfg.Height < 1 {
		writeValidation(w, "logo has invalid dimensions")
		return
	}
	if cfg.Width > maxBrandingLogoDim || cfg.Height > maxBrandingLogoDim {
		writeValidation(w, "logo dimensions must be 4096 px or smaller")
		return
	}
	mime := "image/png"
	if imgFormat == "jpeg" {
		mime = "image/jpeg"
	}
	b, err := s.store.SetBrandingLogo(r.Context(), data, mime,
		sanitizeLogoFilename(hdr.Filename, mime), cfg.Width, cfg.Height, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "branding")
		return
	}
	writeJSON(w, http.StatusOK, brandingWithURL(b))
}

func (s *Server) deleteBrandingLogo(w http.ResponseWriter, r *http.Request) {
	b, err := s.store.DeleteBrandingLogo(r.Context(), userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "branding")
		return
	}
	writeJSON(w, http.StatusOK, brandingWithURL(b))
}
