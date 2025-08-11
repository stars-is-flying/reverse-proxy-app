package config

import (
	"os"
)

type Config struct {
	AdminPort   string  // 管理界面端口
	ProxyPort   string  // 反向代理端口
	ProxySSLPort string  // 反向代理SSL端口
	SSLCertFile string  // SSL证书文件路径
	SSLKeyFile  string  // SSL密钥文件路径
	DatabaseURL string
	JWTSecret   string
}

func Load() *Config {
	return &Config{
		AdminPort:   getEnv("ADMIN_PORT", "8080"),    // 管理界面
		ProxyPort:   getEnv("PROXY_PORT", "80"),      // 反向代理入口
		ProxySSLPort: getEnv("PROXY_SSL_PORT", "443"), // 反向代理SSL入口
		SSLCertFile: getEnv("SSL_CERT_FILE", "./certs/server.crt"), // SSL证书文件
		SSLKeyFile:  getEnv("SSL_KEY_FILE", "./certs/server.key"),  // SSL密钥文件
		DatabaseURL: getEnv("DATABASE_URL", "root:root@tcp(localhost:3306)/proxy_db?charset=utf8mb4&parseTime=True&loc=Local"),
		JWTSecret:   getEnv("JWT_SECRET", "your-super-secret-jwt-key-change-in-production"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
