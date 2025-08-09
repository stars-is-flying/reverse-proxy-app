package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reverse-proxy-app/config"
	"reverse-proxy-app/handlers"
	"reverse-proxy-app/middleware"
	"reverse-proxy-app/models"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/go-sql-driver/mysql"
)

func main() {
	// 获取当前工作目录
	pwd, err := os.Getwd()
	if err != nil {
		log.Fatal("Failed to get current directory:", err)
	}
	log.Printf("Current working directory: %s", pwd)

	// 检查静态文件目录是否存在
	staticDir := filepath.Join(pwd, "static")
	if _, err := os.Stat(staticDir); os.IsNotExist(err) {
		log.Fatal("Static directory not found:", staticDir)
	}
	log.Printf("Static directory found: %s", staticDir)

	// 初始化配置
	cfg := config.Load()

	// 连接数据库
	db, err := sql.Open("mysql", cfg.DatabaseURL)
	if err != nil {
		log.Fatal("Failed to connect to database:", err)
	}
	defer db.Close()

	// 测试数据库连接
	if err := db.Ping(); err != nil {
		log.Fatal("Failed to ping database:", err)
	}
	log.Println("✅ Successfully connected to database")

	// 初始化数据库表
	if err := models.InitDB(db); err != nil {
		log.Fatal("Failed to initialize database:", err)
	}
	log.Println("✅ Database tables initialized")

	// 创建处理器
	h := handlers.NewHandler(db)

	// 使用WaitGroup来同时启动两个服务器
	var wg sync.WaitGroup
	wg.Add(2)

	// 启动管理界面服务器 (8080端口)
	go func() {
		defer wg.Done()
		adminServer := setupAdminServer(h)
		log.Printf("🌐 **管理界面启动** - 端口: %s", cfg.AdminPort)
		log.Printf("📱 访问地址: http://localhost:%s", cfg.AdminPort)
		if err := http.ListenAndServe(":"+cfg.AdminPort, adminServer); err != nil {
			log.Fatal("Admin server failed:", err)
		}
	}()

	// 启动反向代理服务器 (80端口)
	go func() {
		defer wg.Done()
		proxyServer := setupProxyServer(h)
		log.Printf("🔄 **反向代理启动** - 端口: %s", cfg.ProxyPort)
		log.Printf("🚀 代理入口: http://localhost:%s", cfg.ProxyPort)
		if err := http.ListenAndServe(":"+cfg.ProxyPort, proxyServer); err != nil {
			log.Fatal("Proxy server failed:", err)
		}
	}()

	log.Println("🎉 服务器启动完成!")
	log.Println("==================================================")
	log.Printf("管理界面: http://localhost:%s", cfg.AdminPort)
	log.Printf("代理入口: http://localhost:%s", cfg.ProxyPort)
	log.Println("==================================================")

	wg.Wait()
}

// 设置管理界面服务器
func setupAdminServer(h *handlers.Handler) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// 添加CORS支持
	r.Use(func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	})

	// 静态文件服务
	r.Static("/static", "./static")
	
	// 根路径重定向到登录页
	r.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "/static/login.html")
	})
	
	r.GET("/login.html", func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "/static/login.html")
	})
	
	r.GET("/index.html", func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "/static/index.html")
	})

	// API路由
	api := r.Group("/api")
	{
		api.POST("/login", h.Login)
		api.POST("/register", h.Register)
		
		// 需要认证的路由
		auth := api.Group("/").Use(h.AuthMiddleware())
		{
			// 站点管理
			auth.GET("/sites", h.GetSites)
			auth.POST("/sites", h.CreateSite)
			auth.PUT("/sites/:id", h.UpdateSite)
			auth.DELETE("/sites/:id", h.DeleteSite)
			auth.POST("/sites/:id/toggle", h.ToggleSite)
			auth.GET("/proxy/status", h.GetProxyStatus)
			
			// CC防护相关API
			auth.GET("/cc/stats", h.GetCCStats)
			auth.POST("/cc/unblock", h.UnblockIP)
			
			// 访问统计相关API
			auth.GET("/stats/access", h.GetAccessStats)
			auth.GET("/logs/access", h.GetAccessLogs)
			auth.GET("/logs/export", h.ExportAccessLogs)
		}
	}

	// 健康检查
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "ok",
			"service": "admin",
			"message": "管理界面运行正常",
		})
	})

	return r
}

// 设置反向代理服务器
func setupProxyServer(h *handlers.Handler) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// 创建访问日志中间件
	accessLogger := middleware.NewAccessLogger(h.DB())
	
	// 创建CC防护中间件
	ccProtection := middleware.NewCCProtection(h.DB())
	
	// 启动定期任务
	go func() {
		// 每小时汇总统计数据
		accessLogger.DailyStatsAggregation()
	}()
	
	go func() {
		// 每天清理旧日志
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			accessLogger.CleanupOldLogs()
			ccProtection.CleanupExpiredRecords()
		}
	}()

	// 应用中间件（注意顺序：先记录访问，再进行CC防护）
	r.Use(accessLogger.AccessLogMiddleware())
	r.Use(ccProtection.CCProtectionMiddleware())

	// 代理状态检查（不需要记录日志和CC防护）
	r.GET("/proxy-health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"service": "proxy",
			"message": "反向代理运行正常",
		})
	})

	// 所有其他请求都作为反向代理处理
	r.NoRoute(h.ProxyHandler)

	return r
}
