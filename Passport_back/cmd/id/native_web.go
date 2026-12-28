package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type nativeWebTemplates struct {
	pages *template.Template
	copy  map[string]map[string]string
}

type nativeWebView struct {
	Locale, Page, Next, Ref, CSRF, Scope, ErrorKind string
	Copy                                            map[string]string
}

var nativeWebLocales = []string{"en", "ru", "zh-CN"}

func loadNativeWebTemplates(directory string) (*nativeWebTemplates, error) {
	if directory == "" {
		return nil, nil
	}
	files := []string{"native.tmpl", "auth-client.tmpl", "workspace.tmpl", "workspace-client.tmpl", "style.tmpl"}
	for i, name := range files {
		files[i] = filepath.Join(directory, name)
	}
	pages, err := template.ParseFiles(files...)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(directory, "copy.json"))
	if err != nil {
		return nil, err
	}
	var copy map[string]map[string]string
	if err := json.Unmarshal(raw, &copy); err != nil {
		return nil, err
	}
	for _, locale := range nativeWebLocales {
		if len(copy[locale]) == 0 {
			return nil, fmt.Errorf("native web catalog is missing %s", locale)
		}
	}
	return &nativeWebTemplates{pages: pages, copy: copy}, nil
}

func (native *nativeWebTemplates) render(w http.ResponseWriter, r *http.Request, page string, status int, data nativeWebView) bool {
	if native == nil {
		return false
	}
	data.Locale = "en"
	data.Copy = native.copy[data.Locale]
	data.Page = page
	var body bytes.Buffer
	if err := native.pages.ExecuteTemplate(&body, page, data); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if page == "consent" {
		
		w.Header().Set("Referrer-Policy", "strict-origin")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}

func acceptsNativeWebHTML(r *http.Request) bool {
	for _, value := range strings.Split(r.Header.Get("Accept"), ",") {
		kind, parameters, err := mime.ParseMediaType(strings.TrimSpace(value))
		if err != nil || kind != "text/html" {
			continue
		}
		quality, set := parameters["q"]
		weight, err := strconv.ParseFloat(quality, 64)
		if !set || (err == nil && weight > 0 && weight <= 1) {
			return true
		}
	}
	return false
}

func (s *server) oauthWebProblem(w http.ResponseWriter, r *http.Request, status int, kind string) {
	if s.nativeWeb != nil {
		w.Header().Add("Vary", "Accept")
		if acceptsNativeWebHTML(r) && s.nativeWeb.render(w, r, "oauth-error", status, nativeWebView{ErrorKind: kind}) {
			return
		}
	}
	write(w, status, nil)
}
