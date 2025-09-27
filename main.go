package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// User modeli
type User struct {
	ID          int       `json:"id"`
	PhoneNumber string    `json:"phone_number"`
	CreatedAt   time.Time `json:"created_at"`
}

// File modeli
type File struct {
	ID       string          `json:"id"`
	UserID   int             `json:"user_id"`
	Data     json.RawMessage `json:"data"`
	IsPublic bool            `json:"is_public"`
	Created  time.Time       `json:"created"`
	Updated  time.Time       `json:"updated"`
}

// OTP sessiyası
type OTPSession struct {
	Code      string
	CreatedAt time.Time
}

// Request və Response strukturları
type LoginRegisterRequest struct {
	PhoneNumber string `json:"phone_number"`
}

type VerifyOTPRequest struct {
	PhoneNumber string `json:"phone_number"`
	Code        string `json:"code"`
}

type FileRequest struct {
	Data     json.RawMessage `json:"data"`
	IsPublic bool            `json:"is_public"`
}

type Response struct {
	Success bool        `json:"success"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// Global dəyişənlər - thread-safe
var (
	db           *sql.DB
	otpSessions  = make(map[string]OTPSession)
	userSessions = make(map[string]int) // token -> user_id
	sessionsMux  sync.RWMutex
	otpMux       sync.RWMutex
)

// SMS göndərmək üçün method (boş - siz dolduracaqsınız)
func sendSMS(phoneNumber string, code string) bool {
	// Burada sizin SMS API-nizi çağırın
	// phoneNumber - göndəriləcək nömrə  
	// code - göndəriləcək kod
	// true/false qaytarın (uğurlu/uğursuz)
	
	fmt.Printf("SMS göndərilir: %s nömrəsinə %s kodu\n", phoneNumber, code)
	return true // Test üçün həmişə true qaytarır
}

// Yüksək performanslı kod generatoru
func generateOTPCode() string {
	b := make([]byte, 3)
	rand.Read(b)
	return fmt.Sprintf("%06d", int(b[0])<<16|int(b[1])<<8|int(b[2])%1000000)
}

// UUID-yə bənzər unikal ID generator
func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Token generator
func generateToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// JSON response helper
func writeJSONResponse(w http.ResponseWriter, statusCode int, response Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(response)
}

// JSON request parser
func parseJSONRequest(r *http.Request, v interface{}) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(v)
}

// Auth middleware (istəyə bağlı - token olmasa user_id = 0)
func optionalAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		userID := 0 // Default: qonaq istifadəçi
		
		if token != "" {
			// Bearer prefix-ini silin
			if strings.HasPrefix(token, "Bearer ") {
				token = token[7:]
			}

			sessionsMux.RLock()
			id, exists := userSessions[token]
			sessionsMux.RUnlock()
			
			if exists {
				userID = id
			}
		}

		// Context-də user ID-ni saxlayın (0 = qonaq)
		ctx := context.WithValue(r.Context(), "user_id", userID)
		next(w, r.WithContext(ctx))
	}
}

// Auth middleware (token mütləq lazım)
func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		if token == "" {
			writeJSONResponse(w, http.StatusUnauthorized, Response{
				Success: false,
				Message: "Token tələb olunur",
			})
			return
		}

		// Bearer prefix-ini silin
		if strings.HasPrefix(token, "Bearer ") {
			token = token[7:]
		}

		sessionsMux.RLock()
		userID, exists := userSessions[token]
		sessionsMux.RUnlock()

		if !exists {
			writeJSONResponse(w, http.StatusUnauthorized, Response{
				Success: false,
				Message: "Yanlış token",
			})
			return
		}

		// Context-də user ID-ni saxlayın
		ctx := context.WithValue(r.Context(), "user_id", userID)
		next(w, r.WithContext(ctx))
	}
}

// CORS middleware
func corsMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		
		next(w, r)
	}
}

// 1. Login/Register handler
func loginRegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
			Success: false,
			Message: "Yalnız POST metodu dəstəklənir",
		})
		return
	}

	var req LoginRegisterRequest
	if err := parseJSONRequest(r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Yanlış məlumat formatı",
		})
		return
	}

	if req.PhoneNumber == "" {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Telefon nömrəsi tələb olunur",
		})
		return
	}

	// OTP kodu yaradın
	code := generateOTPCode()
	
	// SMS göndərin
	if !sendSMS(req.PhoneNumber, code) {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "SMS göndərilmədi",
		})
		return
	}

	// OTP sessiyasını thread-safe şəkildə saxlayın
	otpMux.Lock()
	otpSessions[req.PhoneNumber] = OTPSession{
		Code:      code,
		CreatedAt: time.Now(),
	}
	otpMux.Unlock()

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Təsdiq kodu göndərildi",
	})
}

// 2. OTP təsdiq handler
func verifyOTPHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
			Success: false,
			Message: "Yalnız POST metodu dəstəklənir",
		})
		return
	}

	var req VerifyOTPRequest
	if err := parseJSONRequest(r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Yanlış məlumat formatı",
		})
		return
	}

	if req.PhoneNumber == "" || req.Code == "" {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Telefon nömrəsi və kod tələb olunur",
		})
		return
	}

	// OTP sessiyasını yoxlayın
	otpMux.RLock()
	session, exists := otpSessions[req.PhoneNumber]
	otpMux.RUnlock()

	if !exists {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "OTP sessiyası tapılmadı",
		})
		return
	}

	// Kodun vaxtının keçib-keçmədiyini yoxlayın (5 dəqiqə)
	if time.Since(session.CreatedAt) > 5*time.Minute {
		otpMux.Lock()
		delete(otpSessions, req.PhoneNumber)
		otpMux.Unlock()
		
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "OTP kodunun vaxtı keçib",
		})
		return
	}

	// Kodu yoxlayın
	if session.Code != req.Code {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Yanlış təsdiq kodu",
		})
		return
	}

	// İstifadəçini tapın və ya yaradın
	var userID int
	err := db.QueryRow("SELECT id FROM users WHERE phone_number = ?", req.PhoneNumber).Scan(&userID)
	
	if err == sql.ErrNoRows {
		// İstifadəçi yoxdur - yaradın
		result, err := db.Exec("INSERT INTO users (phone_number, created_at) VALUES (?, ?)", 
			req.PhoneNumber, time.Now())
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, Response{
				Success: false,
				Message: "İstifadəçi yaradıla bilmədi",
			})
			return
		}
		
		id, _ := result.LastInsertId()
		userID = int(id)
	} else if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Verilənlər bazası xətası",
		})
		return
	}

	// Token yaradın
	token := generateToken()
	
	sessionsMux.Lock()
	userSessions[token] = userID
	sessionsMux.Unlock()

	// OTP sessiyasını silin
	otpMux.Lock()
	delete(otpSessions, req.PhoneNumber)
	otpMux.Unlock()

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Uğurla giriş edildi",
		Data: map[string]interface{}{
			"token":   token,
			"user_id": userID,
		},
	})
}

// 3. File yükləmək handler (token lazım)
func uploadFileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
			Success: false,
			Message: "Yalnız POST metodu dəstəklənir",
		})
		return
	}

	userID := r.Context().Value("user_id").(int)
	
	var req FileRequest
	if err := parseJSONRequest(r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Yanlış məlumat formatı",
		})
		return
	}

	if len(req.Data) == 0 {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Data tələb olunur",
		})
		return
	}

	// File yaradın
	fileID := generateID()
	now := time.Now()
	
	_, err := db.Exec("INSERT INTO files (id, user_id, data, is_public, created, updated) VALUES (?, ?, ?, ?, ?, ?)",
		fileID, userID, string(req.Data), req.IsPublic, now, now)
	
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Fayl saxlanıla bilmədi",
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Fayl uğurla yükləndi",
		Data: map[string]interface{}{
			"file_id":   fileID,
			"is_public": req.IsPublic,
		},
	})
}

// 4. İstifadəçinin öz file-larını əldə etmək (token lazım)
func getMyFilesHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("user_id").(int)

	rows, err := db.Query("SELECT id, user_id, data, is_public, created, updated FROM files WHERE user_id = ? ORDER BY created DESC", userID)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Fayllar əldə edilə bilmədi",
		})
		return
	}
	defer rows.Close()

	var files []File
	for rows.Next() {
		var file File
		var dataStr string
		err := rows.Scan(&file.ID, &file.UserID, &dataStr, &file.IsPublic, &file.Created, &file.Updated)
		if err != nil {
			continue
		}
		file.Data = json.RawMessage(dataStr)
		files = append(files, file)
	}

	if files == nil {
		files = []File{}
	}

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Fayllar uğurla əldə edildi",
		Data:    files,
	})
}

// 5. Bütün public file-ları əldə etmək (token lazım deyil)
func getPublicFilesHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id, user_id, data, is_public, created, updated FROM files WHERE is_public = 1 ORDER BY created DESC")
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Public fayllar əldə edilə bilmədi",
		})
		return
	}
	defer rows.Close()

	var files []File
	for rows.Next() {
		var file File
		var dataStr string
		err := rows.Scan(&file.ID, &file.UserID, &dataStr, &file.IsPublic, &file.Created, &file.Updated)
		if err != nil {
			continue
		}
		file.Data = json.RawMessage(dataStr)
		files = append(files, file)
	}

	if files == nil {
		files = []File{}
	}

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Public fayllar uğurla əldə edildi",
		Data:    files,
	})
}

// 6. ID ilə file əldə etmək (public olsa token lazım deyil, private olsa sahib olmalı)
func getFileByIDHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("user_id").(int) // 0 = qonaq istifadəçi
	fileID := strings.TrimPrefix(r.URL.Path, "/api/files/")

	if fileID == "" {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "File ID tələb olunur",
		})
		return
	}

	var file File
	var dataStr string
	err := db.QueryRow("SELECT id, user_id, data, is_public, created, updated FROM files WHERE id = ?", 
		fileID).Scan(&file.ID, &file.UserID, &dataStr, &file.IsPublic, &file.Created, &file.Updated)
	
	if err != nil {
		writeJSONResponse(w, http.StatusNotFound, Response{
			Success: false,
			Message: "Fayl tapılmadı",
		})
		return
	}

	// Public faylı hamı baxa bilər, private faylı yalnız sahibi
	if !file.IsPublic && (userID == 0 || userID != file.UserID) {
		writeJSONResponse(w, http.StatusForbidden, Response{
			Success: false,
			Message: "Bu faylı görmək icazəniz yoxdur",
		})
		return
	}

	file.Data = json.RawMessage(dataStr)

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Fayl tapıldı",
		Data:    file,
	})
}

// 7. File yenilənmək handler (yalnız sahib)
func updateFileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "PUT" {
		writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
			Success: false,
			Message: "Yalnız PUT metodu dəstəklənir",
		})
		return
	}

	userID := r.Context().Value("user_id").(int)
	fileID := strings.TrimPrefix(r.URL.Path, "/api/files/")

	if fileID == "" {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "File ID tələb olunur",
		})
		return
	}

	var req FileRequest
	if err := parseJSONRequest(r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "Yanlış məlumat formatı",
		})
		return
	}

	// Faylın mövcudluğunu və sahibliyini yoxlayın
	var exists int
	err := db.QueryRow("SELECT 1 FROM files WHERE id = ? AND user_id = ?", fileID, userID).Scan(&exists)
	if err != nil {
		writeJSONResponse(w, http.StatusNotFound, Response{
			Success: false,
			Message: "Fayl tapılmadı və ya sizin deyil",
		})
		return
	}

	// Faylı yeniləyin
	_, err = db.Exec("UPDATE files SET data = ?, is_public = ?, updated = ? WHERE id = ? AND user_id = ?",
		string(req.Data), req.IsPublic, time.Now(), fileID, userID)
	
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Fayl yenilənə bilmədi",
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Fayl uğurla yeniləndi",
	})
}

// 8. File silmək handler (yalnız sahib)
func deleteFileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "DELETE" {
		writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
			Success: false,
			Message: "Yalnız DELETE metodu dəstəklənir",
		})
		return
	}

	userID := r.Context().Value("user_id").(int)
	fileID := strings.TrimPrefix(r.URL.Path, "/api/files/")

	if fileID == "" {
		writeJSONResponse(w, http.StatusBadRequest, Response{
			Success: false,
			Message: "File ID tələb olunur",
		})
		return
	}

	result, err := db.Exec("DELETE FROM files WHERE id = ? AND user_id = ?", fileID, userID)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, Response{
			Success: false,
			Message: "Fayl silinə bilmədi",
		})
		return
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		writeJSONResponse(w, http.StatusNotFound, Response{
			Success: false,
			Message: "Fayl tapılmadı və ya sizin deyil",
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, Response{
		Success: true,
		Message: "Fayl uğurla silindi",
	})
}

// Router - yüksək performanslı routing
func router(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/auth/login":
		corsMiddleware(loginRegisterHandler)(w, r)
	case path == "/auth/verify":
		corsMiddleware(verifyOTPHandler)(w, r)
	case path == "/api/files/my":
		// İstifadəçinin öz file-ları (token lazım)
		if r.Method == "GET" {
			corsMiddleware(authMiddleware(getMyFilesHandler))(w, r)
		} else {
			writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
				Success: false,
				Message: "Yalnız GET metodu dəstəklənir",
			})
		}
	case path == "/api/files/public":
		// Public file-lar (token lazım deyil)
		if r.Method == "GET" {
			corsMiddleware(getPublicFilesHandler)(w, r)
		} else {
			writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
				Success: false,
				Message: "Yalnız GET metodu dəstəklənir",
			})
		}
	case path == "/api/files":
		// File yüklə (token lazım)
		if r.Method == "POST" {
			corsMiddleware(authMiddleware(uploadFileHandler))(w, r)
		} else {
			writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
				Success: false,
				Message: "Yalnız POST metodu dəstəklənir",
			})
		}
	case strings.HasPrefix(path, "/api/files/") && len(strings.TrimPrefix(path, "/api/files/")) > 0:
		// Spesifik file əməliyyatları
		switch r.Method {
		case "GET":
			// ID ilə file əldə et (public olsa token lazım deyil)
			corsMiddleware(optionalAuthMiddleware(getFileByIDHandler))(w, r)
		case "PUT":
			// File yenilə (token lazım, sahib olmalı)
			corsMiddleware(authMiddleware(updateFileHandler))(w, r)
		case "DELETE":
			// File sil (token lazım, sahib olmalı)
			corsMiddleware(authMiddleware(deleteFileHandler))(w, r)
		default:
			writeJSONResponse(w, http.StatusMethodNotAllowed, Response{
				Success: false,
				Message: "Metod dəstəklənmir",
			})
		}
	default:
		writeJSONResponse(w, http.StatusNotFound, Response{
			Success: false,
			Message: "Endpoint tapılmadı",
		})
	}
}

// Verilənlər bazasını başlatmaq
func initDB() error {
	var err error
	db, err = sql.Open("sqlite3", "api.db?cache=shared&mode=rwc&_journal_mode=WAL")
	if err != nil {
		return err
	}

	// Connection pool settings
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(5 * time.Minute)

	// Cədvəlləri yaradın
	userTable := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		phone_number TEXT UNIQUE NOT NULL,
		created_at DATETIME NOT NULL
	)`

	fileTable := `
	CREATE TABLE IF NOT EXISTS files (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		data TEXT NOT NULL,
		is_public BOOLEAN DEFAULT 0,
		created DATETIME NOT NULL,
		updated DATETIME NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id)
	)`

	if _, err := db.Exec(userTable); err != nil {
		return err
	}

	if _, err := db.Exec(fileTable); err != nil {
		return err
	}

	// İndekslər
	db.Exec("CREATE INDEX IF NOT EXISTS idx_files_user_id ON files(user_id)")
	db.Exec("CREATE INDEX IF NOT EXISTS idx_files_created ON files(created)")
	db.Exec("CREATE INDEX IF NOT EXISTS idx_files_is_public ON files(is_public)")

	return nil
}

// Sessiya təmizləmə - memory leak-i qarşısını alır
func cleanupSessions() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		
		// Köhnə OTP sessiyalarını təmizləyin
		otpMux.Lock()
		for phone, session := range otpSessions {
			if now.Sub(session.CreatedAt) > 10*time.Minute {
				delete(otpSessions, phone)
			}
		}
		otpMux.Unlock()
	}
}

func main() {
	// Verilənlər bazasını başladın
	if err := initDB(); err != nil {
		log.Fatal("Verilənlər bazası başladıla bilmədi:", err)
	}
	defer db.Close()

	// Sessiya təmizləmə goroutine başladın
	go cleanupSessions()

	// HTTP server konfiqurasiyası
	server := &http.Server{
		Addr:           ":8080",
		Handler:        http.HandlerFunc(router),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 1 << 20, // 1MB
	}

	fmt.Println("Yüksək performanslı server 8080 portunda başladı...")
	log.Fatal(server.ListenAndServe())
}