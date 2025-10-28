package auth

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
)

// LoginRequest represents the login request payload
type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginResponse represents the login response
type LoginResponse struct {
	Token    string `json:"token"`
	Message  string `json:"message"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// RefreshRequest represents the token refresh request
type RefreshRequest struct {
	Token string `json:"token" binding:"required"`
}

// Handlers contains all authentication related handlers
type Handlers struct {
	jwtManager *JWTManager
}

// NewHandlers creates a new authentication handlers instance
func NewHandlers(jwtManager *JWTManager) *Handlers {
	return &Handlers{
		jwtManager: jwtManager,
	}
}

// LoginHandler handles user login
func (ah *Handlers) LoginHandler(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		slog.Warn("Invalid login request format", "error", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request format"})

		return
	}

	// Validate credentials
	isValid, role, err := ah.validateCredentials(req.Username, req.Password)
	if err != nil {
		slog.Error("Error validating credentials", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})

		return
	}

	if !isValid {
		slog.Warn("Invalid login attempt", "username", req.Username)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})

		return
	}

	// Generate JWT token
	token, err := ah.jwtManager.GenerateToken(req.Username, role)
	if err != nil {
		slog.Error("Failed to generate JWT token", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})

		return
	}

	slog.Info("Successful login", "username", req.Username, "role", role)
	c.JSON(http.StatusOK, LoginResponse{
		Token:    token,
		Message:  "Login successful",
		Username: req.Username,
		Role:     role,
	})
}

// RefreshHandler handles token refresh
func (ah *Handlers) RefreshHandler(c *gin.Context) {
	var req RefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request format"})

		return
	}

	newToken, err := ah.jwtManager.RefreshToken(req.Token)
	if err != nil {
		slog.Warn("Token refresh failed", "error", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})

		return
	}

	c.JSON(http.StatusOK, gin.H{
		"token":   newToken,
		"message": "Token refreshed successfully",
	})
}

// ProfileHandler returns user profile information
func (ah *Handlers) ProfileHandler(c *gin.Context) {
	username, exists := c.Get("username")
	if !exists {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Username not found in context"})

		return
	}

	role, _ := c.Get("role")

	c.JSON(http.StatusOK, gin.H{
		"username": username,
		"role":     role,
		"message":  "Profile data retrieved successfully",
	})
}

// LogoutHandler handles user logout (client-side token invalidation)
func (ah *Handlers) LogoutHandler(c *gin.Context) {
	username, _ := c.Get("username")

	slog.Info("User logged out", "username", username)
	c.JSON(http.StatusOK, gin.H{
		"message": "Logged out successfully",
	})
}

// validateCredentials validates username and password
func (ah *Handlers) validateCredentials(username, password string) (isValid bool, role string, err error) {
	// Load admin credentials from environment
	adminUser := os.Getenv("CRU_ADMIN_USER")
	adminPass := os.Getenv("CRU_ADMIN_PASS")

	if adminUser == "" || adminPass == "" {
		return false, "", fmt.Errorf("admin credentials not configured")
	}

	// Check if credentials match admin
	if username == adminUser && password == adminPass {
		return true, "admin", nil
	}

	// Here you could add more user types/validation logic
	// For example, check against a database, LDAP, etc.

	return false, "", nil
}

// AdminHandler provides admin-specific functionality
func (ah *Handlers) AdminHandler(c *gin.Context) {
	username, _ := c.Get("username")
	role, _ := c.Get("role")

	c.JSON(http.StatusOK, gin.H{
		"message":    "Admin panel access granted",
		"username":   username,
		"role":       role,
		"admin_data": "Secret admin information",
		"timestamp":  "2025-10-28T17:30:00Z",
	})
}
