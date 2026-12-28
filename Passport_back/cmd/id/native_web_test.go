package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativeWebDefaultsToEnglish(t *testing.T) {
	native, err := loadNativeWebTemplates("../../web/native")
	if err != nil {
		t.Fatal(err)
	}

	for _, language := range []string{"ru-RU,ru;q=0.9", "zh-CN,zh;q=0.9", "en-US"} {
		t.Run(language, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/login", nil)
			request.Header.Set("Accept-Language", language)
			response := httptest.NewRecorder()
			if !native.render(response, request, "sign-in", http.StatusOK, nativeWebView{}) {
				t.Fatal("could not render sign-in page")
			}
			body := response.Body.String()
			if !strings.Contains(body, `<html lang="en">`) || !strings.Contains(body, `<h1 data-i18n="sign_in_title">Sign in to ZENIT ID</h1>`) {
				t.Fatalf("initial page is not English for Accept-Language %q", language)
			}
		})
	}
}
