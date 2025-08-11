// 全局变量
let sites = [];
let ccStats = {};
let currentEditId = null;
let currentView = 'dashboard';
// 在现有的全局变量中添加
let accessStats = {};
let accessLogs = [];
let currentLogsPage = 1;
let currentChart = 'daily';

// 页面加载完成后初始化
document.addEventListener('DOMContentLoaded', function() {
    checkAuth();
    loadUserInfo();
    loadSites();
    loadCCStats();
    setupEventListeners();
    setupNavigation();

    if (window.location.hash === '#stats') {
        setTimeout(() => {
            showView('stats');
        }, 100);
    }
});

// 检查用户认证
function checkAuth() {
    const token = localStorage.getItem('token');
    if (!token) {
        window.location.href = '/login.html';
        return;
    }
}

// 加载用户信息
function loadUserInfo() {
    const username = localStorage.getItem('username');
    if (username) {
        document.getElementById('username').textContent = username;
    }
}

// 设置事件监听器
function setupEventListeners() {
    // 搜索功能
    document.getElementById('searchInput').addEventListener('input', filterSites);
    
    // 表单提交
    document.getElementById('siteForm').addEventListener('submit', handleSiteSubmit);
    document.getElementById('unblockForm').addEventListener('submit', handleUnblockSubmit);
    
    // CC防护设置切换
    document.getElementById('ccProtection').addEventListener('change', toggleCCSettings);
    
    // CVE防护设置切换
    document.getElementById('cveProtection').addEventListener('change', toggleCVESettings);
    
    // CC防护参数变化时更新预览
    ['ccLimit', 'ccWindow', 'ccBlockDuration'].forEach(id => {
        document.getElementById(id).addEventListener('input', updateCCPreview);
    });
    
    // 模态框关闭
    window.addEventListener('click', function(event) {
        const siteModal = document.getElementById('siteModal');
        const unblockModal = document.getElementById('unblockModal');
        if (event.target === siteModal) {
            closeModal();
        }
        if (event.target === unblockModal) {
            closeUnblockModal();
        }
    });
}

function setupNavigation() {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', function(e) {
            e.preventDefault();
            const href = this.getAttribute('href');
            if (href === '#dashboard') {
                showView('dashboard');
            } else if (href === '#sites') {
                showView('sites');
            } else if (href === '#cc-stats') {
                showView('cc-stats');
            } else if (href === '#cve-stats') {
                showView('cve-stats');
            } else if (href === '#cve-management') {
                showView('cve-management');
            } else if (href === '#stats') {
                showView('stats');
            } else if (href === '#logs') {
                showView('logs');
            } else {
                showNotification('功能开发中...', 'info');
            }
        });
    });
}


// 显示视图
// 更新showView函数
function showView(viewName) {
    // 隐藏所有视图
    document.querySelectorAll('.view').forEach(view => {
        view.classList.remove('active');
    });
    
    // 移除所有导航激活状态
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.remove('active');
    });
    
    // 显示对应视图
    if (viewName === 'dashboard') {
        document.getElementById('dashboardView').classList.add('active');
        document.querySelector('a[href="#dashboard"]').classList.add('active');
        document.getElementById('pageTitle').textContent = '仪表盘';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'dashboard';
    } else if (viewName === 'sites') {
        document.getElementById('sitesView').classList.add('active');
        document.querySelector('a[href="#sites"]').classList.add('active');
        document.getElementById('pageTitle').textContent = '站点管理';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'sites';
        loadSites();
    } else if (viewName === 'cc-stats') {
        document.getElementById('ccStatsView').classList.add('active');
        document.querySelector('a[href="#cc-stats"]').classList.add('active');
        document.getElementById('pageTitle').textContent = 'CC防护统计';
        // 显示CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'flex';
        currentView = 'cc-stats';
        loadCCStats();
    } else if (viewName === 'stats') {
        document.getElementById('statsView').classList.add('active');
        document.querySelector('a[href="#stats"]').classList.add('active');
        document.getElementById('pageTitle').textContent = '访问统计';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'stats';
        loadAccessStats();
        setupStatsControls();
    } else if (viewName === 'cve-stats') {
        document.getElementById('cveStatsView').classList.add('active');
        document.querySelector('a[href="#cve-stats"]').classList.add('active');
        document.getElementById('pageTitle').textContent = 'CVE防护统计';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'cve-stats';
        loadCVEStats();
    } else if (viewName === 'cve-management') {
        document.getElementById('cveManagementView').classList.add('active');
        document.querySelector('a[href="#cve-management"]').classList.add('active');
        document.getElementById('pageTitle').textContent = 'CVE管理';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'cve-management';
        loadCVERules();
    } else if (viewName === 'logs') {
        document.getElementById('logsView').classList.add('active');
        document.querySelector('a[href="#logs"]').classList.add('active');
        document.getElementById('pageTitle').textContent = '访问日志';
        // 隐藏CC统计按钮
        const ccStatsBtn = document.getElementById('ccStatsBtn');
        if (ccStatsBtn) ccStatsBtn.style.display = 'none';
        currentView = 'logs';
        loadAccessLogs();
    }
}

function setupStatsControls() {
    // 时间范围选择
    document.getElementById('statsTimeRange').addEventListener('change', loadAccessStats);
    
    // 站点过滤
    document.getElementById('statsSiteFilter').addEventListener('change', loadAccessStats);
    
    // 图表切换
    document.querySelectorAll('.chart-toggle').forEach(btn => {
        btn.addEventListener('click', function() {
            document.querySelectorAll('.chart-toggle').forEach(b => b.classList.remove('active'));
            this.classList.add('active');
            currentChart = this.dataset.chart;
            renderTrendsChart();
        });
    });
    
    // 日志搜索和过滤
    document.getElementById('logsSearch').addEventListener('input', debounce(loadAccessLogs, 500));
    document.getElementById('logsMethodFilter').addEventListener('change', loadAccessLogs);
    document.getElementById('logsStatusFilter').addEventListener('change', loadAccessLogs);
    
    // 加载站点列表到过滤器
    loadSitesForFilter();
}


// 渲染访问统计概览
function renderAccessStats() {
    document.getElementById('totalRequests').textContent = formatNumber(accessStats.total_requests || 0);
    document.getElementById('uniqueVisitors').textContent = formatNumber(accessStats.unique_visitors || 0);
    document.getElementById('avgResponseTime').textContent = Math.round(accessStats.avg_response_time || 0) + 'ms';
    document.getElementById('successRate').textContent = (accessStats.success_rate || 0).toFixed(1) + '%';
    
    // 今日请求数显示在变化指示中
    const todayChange = accessStats.today_requests || 0;
    document.getElementById('requestsChange').textContent = `今日: ${formatNumber(todayChange)}`;
}

// 渲染图表
function renderCharts() {
    renderTrendsChart();
    renderCountriesChart();
    renderStatusChart();
    renderPathsChart();
}

// 渲染趋势图表
function renderTrendsChart() {
    const canvas = document.getElementById('trendsChart');
    const ctx = canvas.getContext('2d');
    
    // 清空画布
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    let data, labels;
    if (currentChart === 'daily') {
        data = accessStats.daily_stats || [];
        labels = data.map(d => formatDateShort(d.date));
    } else {
        data = accessStats.hourly_stats || [];
        labels = data.map(d => d.hour + ':00');
    }
    
    if (data.length === 0) {
        ctx.fillStyle = '#999';
        ctx.font = '14px Arial';
        ctx.textAlign = 'center';
        ctx.fillText('暂无数据', canvas.width / 2, canvas.height / 2);
        return;
    }
    
    // 简单的折线图实现
    const values = data.map(d => d.count);
    const maxValue = Math.max(...values) || 1;
    const padding = 40;
    const chartWidth = canvas.width - padding * 2;
    const chartHeight = canvas.height - padding * 2;
    
    // 绘制网格线
    ctx.strokeStyle = '#e0e0e0';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i++) {
        const y = padding + (chartHeight / 5) * i;
        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(canvas.width - padding, y);
        ctx.stroke();
    }
    
    // 绘制折线
    if (values.length > 0) {
        ctx.strokeStyle = '#667eea';
        ctx.lineWidth = 3;
        ctx.beginPath();
        
        values.forEach((value, index) => {
            const x = padding + (chartWidth / (values.length - 1 || 1)) * index;
            const y = padding + chartHeight - (value / maxValue) * chartHeight;
            
            if (index === 0) {
                ctx.moveTo(x, y);
            } else {
                ctx.lineTo(x, y);
            }
        });
        
        ctx.stroke();
        
        // 绘制数据点
        ctx.fillStyle = '#667eea';
        values.forEach((value, index) => {
            const x = padding + (chartWidth / (values.length - 1 || 1)) * index;
            const y = padding + chartHeight - (value / maxValue) * chartHeight;
            
            ctx.beginPath();
            ctx.arc(x, y, 4, 0, Math.PI * 2);
            ctx.fill();
        });
    }
    
    // 绘制Y轴标签
    ctx.fillStyle = '#666';
    ctx.font = '12px Arial';
    ctx.textAlign = 'right';
    for (let i = 0; i <= 5; i++) {
        const value = Math.round((maxValue / 5) * (5 - i));
        const y = padding + (chartHeight / 5) * i + 4;
        ctx.fillText(formatNumber(value), padding - 10, y);
    }
}

// 渲染地区分布
function renderCountriesChart() {
    const container = document.getElementById('countriesChart');
    const countries = accessStats.top_countries || [];
    
    if (countries.length === 0) {
        container.innerHTML = '<div class="no-data">暂无数据</div>';
        return;
    }
    
    container.innerHTML = countries.map(country => `
        <div class="country-item">
            <div class="country-info">
                <span class="country-name">${country.country}</span>
                <span class="country-count">${formatNumber(country.count)}</span>
            </div>
            <div class="country-bar">
                <div class="country-progress" style="width: ${country.percent}%"></div>
            </div>
            <span class="country-percent">${country.percent.toFixed(1)}%</span>
        </div>
    `).join('');
}

// 渲染状态码分布
function renderStatusChart() {
    const canvas = document.getElementById('statusChart');
    const ctx = canvas.getContext('2d');
    const statusData = accessStats.status_code_stats || [];
    
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    if (statusData.length === 0) {
        ctx.fillStyle = '#999';
        ctx.font = '14px Arial';
        ctx.textAlign = 'center';
        ctx.fillText('暂无数据', canvas.width / 2, canvas.height / 2);
        return;
    }
    
    // 简单的饼图实现
    const centerX = canvas.width / 2;
    const centerY = canvas.height / 2;
    const radius = Math.min(centerX, centerY) - 20;
    
    let currentAngle = 0;
    const colors = ['#27ae60', '#3498db', '#f39c12', '#e74c3c', '#9b59b6'];
    
    statusData.forEach((status, index) => {
        const sliceAngle = (status.percent / 100) * 2 * Math.PI;
        
        // 绘制扇形
        ctx.fillStyle = colors[index % colors.length];
        ctx.beginPath();
        ctx.moveTo(centerX, centerY);
        ctx.arc(centerX, centerY, radius, currentAngle, currentAngle + sliceAngle);
        ctx.closePath();
        ctx.fill();
        
        // 绘制标签
        const labelAngle = currentAngle + sliceAngle / 2;
        const labelX = centerX + Math.cos(labelAngle) * (radius + 30);
        const labelY = centerY + Math.sin(labelAngle) * (radius + 30);
        
        ctx.fillStyle = '#333';
        ctx.font = '12px Arial';
        ctx.textAlign = 'center';
        ctx.fillText(`${status.status_code} (${status.percent.toFixed(1)}%)`, labelX, labelY);
        
        currentAngle += sliceAngle;
    });
}

// 渲染热门路径
function renderPathsChart() {
    const container = document.getElementById('pathsChart');
    const paths = accessStats.top_paths || [];
    
    if (paths.length === 0) {
        container.innerHTML = '<div class="no-data">暂无数据</div>';
        return;
    }
    
    const maxCount = Math.max(...paths.map(p => p.count)) || 1;
    
    container.innerHTML = paths.map(path => `
        <div class="path-item">
            <div class="path-info">
                <span class="path-url" title="${path.path}">${truncateText(path.path, 40)}</span>
                <div class="path-stats">
                    <span class="path-count">${formatNumber(path.count)} 次</span>
                    <span class="path-time">${Math.round(path.avg_time)}ms</span>
                </div>
            </div>
            <div class="path-bar">
                <div class="path-progress" style="width: ${(path.count / maxCount) * 100}%"></div>
            </div>
        </div>
    `).join('');
}

// 加载访问日志
async function loadAccessLogs(page = 1) {
    try {
        const search = document.getElementById('logsSearch')?.value || '';
        const method = document.getElementById('logsMethodFilter')?.value || '';
        const status = document.getElementById('logsStatusFilter')?.value || '';
        const siteId = document.getElementById('statsSiteFilter')?.value || '';
        
        const params = new URLSearchParams({
            page: page.toString(),
            limit: '20'
        });
        
        if (search) params.append('ip', search);
        if (method) params.append('method', method);
        if (status) params.append('status', status);
        if (siteId) params.append('site_id', siteId);
        
        const response = await fetch(`/api/logs/access?${params}`, {
            headers: getAuthHeaders()
        });

        if (response.ok) {
            const data = await response.json();
            accessLogs = data.logs || [];
            currentLogsPage = page;
            renderAccessLogs();
            renderLogsPagination(data.pages || 1, page);
        } else {
            throw new Error('Failed to load logs');
        }
    } catch (error) {
        console.error('Error loading access logs:', error);
        showNotification('加载访问日志失败', 'error');
    }
}

// 渲染访问日志
function renderAccessLogs() {
    const tbody = document.getElementById('logsTableBody');
    
    if (!accessLogs || accessLogs.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="8" class="empty-state">
                    <div class="empty-content">
                        <i class="fas fa-file-alt"></i>
                        <h3>暂无访问日志</h3>
                        <p>当前条件下没有找到访问记录</p>
                    </div>
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = accessLogs.map(log => `
        <tr>
            <td>
                <div class="log-time">
                    ${formatDateTime(log.created_at)}
                </div>
            </td>
            <td>
                <div class="log-site">
                    <strong>${log.site_name}</strong>
                    <small>${log.domain}</small>
                </div>
            </td>
            <td>
                <div class="log-ip">
                    <i class="fas fa-user"></i>
                    ${log.client_ip}
                </div>
            </td>
            <td>
                <span class="method-badge method-${log.method.toLowerCase()}">
                    ${log.method}
                </span>
            </td>
            <td>
                <div class="log-path" title="${log.path}">
                    ${truncateText(log.path, 30)}
                </div>
            </td>
            <td>
                <span class="status-badge status-${getStatusClass(log.status_code)}">
                    ${log.status_code}
                </span>
            </td>
            <td>
                <div class="response-time ${getResponseTimeClass(log.response_time)}">
                    ${log.response_time}ms
                </div>
            </td>
            <td>
                <div class="log-location">
                    <i class="fas fa-map-marker-alt"></i>
                    ${log.country}${log.city && log.city !== log.country ? ', ' + log.city : ''}
                </div>
            </td>
        </tr>
    `).join('');
}

// 渲染日志分页
function renderLogsPagination(totalPages, currentPage) {
    const container = document.getElementById('logsPagination');
    
    if (totalPages <= 1) {
        container.innerHTML = '';
        return;
    }
    
    let paginationHTML = '';
    
    // 上一页
    if (currentPage > 1) {
        paginationHTML += `<button class="page-btn" onclick="loadAccessLogs(${currentPage - 1})">上一页</button>`;
    }
    
    // 页码
    const startPage = Math.max(1, currentPage - 2);
    const endPage = Math.min(totalPages, currentPage + 2);
    
    if (startPage > 1) {
        paginationHTML += `<button class="page-btn" onclick="loadAccessLogs(1)">1</button>`;
        if (startPage > 2) {
            paginationHTML += `<span class="page-dots">...</span>`;
        }
    }
    
    for (let i = startPage; i <= endPage; i++) {
        paginationHTML += `<button class="page-btn ${i === currentPage ? 'active' : ''}" onclick="loadAccessLogs(${i})">${i}</button>`;
    }
    
    if (endPage < totalPages) {
        if (endPage < totalPages - 1) {
            paginationHTML += `<span class="page-dots">...</span>`;
        }
        paginationHTML += `<button class="page-btn" onclick="loadAccessLogs(${totalPages})">${totalPages}</button>`;
    }
    
    // 下一页
    if (currentPage < totalPages) {
        paginationHTML += `<button class="page-btn" onclick="loadAccessLogs(${currentPage + 1})">下一页</button>`;
    }
    
    container.innerHTML = paginationHTML;
}

// 导出访问日志
async function exportLogs() {
    try {
        const timeRange = document.getElementById('statsTimeRange')?.value || '7';
        const siteId = document.getElementById('statsSiteFilter')?.value || '';
        
        const params = new URLSearchParams();
        
        if (siteId) params.append('site_id', siteId);
        
        // 设置日期范围
        const endDate = new Date();
        const startDate = new Date();
        startDate.setDate(endDate.getDate() - parseInt(timeRange));
        
        params.append('start_date', startDate.toISOString().split('T')[0]);
        params.append('end_date', endDate.toISOString().split('T')[0]);
        
        // 创建下载链接
        const url = `/api/logs/export?${params}`;
        const link = document.createElement('a');
        link.href = url;
        link.style.display = 'none';
        
        // 设置认证头
        const token = localStorage.getItem('token');
        if (token) {
            // 由于无法为<a>标签设置自定义头，我们使用fetch下载
            const response = await fetch(url, {
                headers: getAuthHeaders()
            });
            
            if (response.ok) {
                const blob = await response.blob();
                const downloadUrl = window.URL.createObjectURL(blob);
                link.href = downloadUrl;
                link.download = `access_logs_${new Date().toISOString().split('T')[0]}.csv`;
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
                window.URL.revokeObjectURL(downloadUrl);
                
                showNotification('日志导出成功', 'success');
            } else {
                throw new Error('导出失败');
            }
        }
    } catch (error) {
        console.error('Error exporting logs:', error);
        showNotification('导出日志失败', 'error');
    }
}

// 加载站点列表到过滤器
function loadSitesForFilter() {
    const select = document.getElementById('statsSiteFilter');
    if (!select || !sites) return;
    
    // 清空现有选项（保留"所有站点"）
    select.innerHTML = '<option value="">所有站点</option>';
    
    // 添加站点选项
    sites.forEach(site => {
        const option = document.createElement('option');
        option.value = site.id;
        option.textContent = `${site.name} (${site.domain})`;
        select.appendChild(option);
    });
}

// 工具函数
function formatNumber(num) {
    if (num >= 1000000) {
        return (num / 1000000).toFixed(1) + 'M';
    } else if (num >= 1000) {
        return (num / 1000).toFixed(1) + 'K';
    }
    return num.toString();
}

function formatDateShort(dateStr) {
    const date = new Date(dateStr);
    return `${date.getMonth() + 1}/${date.getDate()}`;
}

function formatDateTime(dateStr) {
    const date = new Date(dateStr);
    const now = new Date();
    const diff = now - date;
    
    if (diff < 60000) { // 1分钟内
        return '刚刚';
    } else if (diff < 3600000) { // 1小时内
        return Math.floor(diff / 60000) + '分钟前';
    } else if (diff < 86400000) { // 24小时内
        return Math.floor(diff / 3600000) + '小时前';
    } else {
        return date.toLocaleString('zh-CN', {
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit'
        });
    }
}

function truncateText(text, maxLength) {
    if (text.length <= maxLength) return text;
    return text.substring(0, maxLength) + '...';
}

function getStatusClass(statusCode) {
    if (statusCode >= 200 && statusCode < 300) return 'success';
    if (statusCode >= 300 && statusCode < 400) return 'warning';
    if (statusCode >= 400 && statusCode < 500) return 'error';
    if (statusCode >= 500) return 'critical';
    return 'info';
}

function getResponseTimeClass(responseTime) {
    if (responseTime < 100) return 'fast';
    if (responseTime < 500) return 'normal';
    if (responseTime < 1000) return 'slow';
    return 'very-slow';
}

function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

async function loadAccessStats() {
    try {
        showLoading('正在加载统计数据...');
        
        const timeRange = document.getElementById('statsTimeRange')?.value || '7';
        const siteId = document.getElementById('statsSiteFilter')?.value || '';
        
        const params = new URLSearchParams({
            days: timeRange
        });
        
        if (siteId) {
            params.append('site_id', siteId);
        }
        
        const response = await fetch(`/api/stats/access?${params}`, {
            headers: getAuthHeaders()
        });

        if (response.ok) {
            accessStats = await response.json();
            renderAccessStats();
            renderCharts();
        } else {
            throw new Error('Failed to load stats');
        }
    } catch (error) {
        console.error('Error loading access stats:', error);
        showNotification('加载统计数据失败', 'error');
    } finally {
        hideLoading();
    }
}

// 获取认证头
function getAuthHeaders() {
    const token = localStorage.getItem('token');
    return {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
    };
}

// 加载站点列表
async function loadSites() {
    try {
        showLoading('正在加载站点...');
        
        const response = await fetch('/api/sites', {
            headers: getAuthHeaders()
        });

        if (response.status === 401) {
            localStorage.removeItem('token');
            window.location.href = '/login.html';
            return;
        }

        if (response.ok) {
            sites = await response.json();
            renderSites(sites);
            updateStats();
        } else {
            throw new Error('Failed to load sites');
        }
    } catch (error) {
        console.error('Error loading sites:', error);
        showNotification('加载站点失败', 'error');
    } finally {
        hideLoading();
    }
}

// 加载CC防护统计
async function loadCCStats() {
    try {
        const response = await fetch('/api/cc/stats', {
            headers: getAuthHeaders()
        });

        if (response.ok) {
            ccStats = await response.json();
            updateCCStats();
            renderCCRecords();
        }
    } catch (error) {
        console.error('Error loading CC stats:', error);
    }
}

// 渲染站点列表
function renderSites(sitesToRender) {
    const sitesGrid = document.getElementById('sitesGrid');
    
    if (!sitesToRender || sitesToRender.length === 0) {
        sitesGrid.innerHTML = `
            <div class="empty-state">
                <div class="empty-content">
                    <i class="fas fa-inbox"></i>
                    <h3>暂无站点数据</h3>
                    <p>点击右上角"添加站点"按钮创建您的第一个反向代理站点</p>
                    <button class="btn-primary" onclick="showAddModal()">
                        <i class="fas fa-plus"></i>
                        立即添加
                    </button>
                </div>
            </div>
        `;
        return;
    }

    sitesGrid.innerHTML = sitesToRender.map(site => {
        const statusClass = site.status ? 'running' : 'paused';
        const statusText = site.status ? '运行中' : '已暂停';
        const toggleText = site.status ? '暂停' : '启用';
        const toggleIcon = site.status ? 'pause' : 'play';
        
        // CC防护状态显示
        const ccStatus = site.cc_protection ? 
            `<span class="protection-enabled">已启用</span>
             <div class="protection-details">
                 <small>限制: ${site.cc_limit}次/${site.cc_window_seconds}秒</small><br>
                 <small>封禁: ${Math.round(site.cc_block_duration/60)}分钟</small>
             </div>` : 
            '<span class="protection-disabled">未启用</span>';
            
        // CVE防护状态显示
        const cveStatus = site.cve_protection ? 
            '<span class="protection-enabled">已启用</span>' : 
            '<span class="protection-disabled">未启用</span>';
        
        return `
            <div class="site-card">
                <div class="site-header">
                    <h3>${site.name}</h3>
                    <span class="status-badge ${statusClass}">${statusText}</span>
                </div>
                
                <div class="site-info">
                    <p><strong>域名:</strong> ${site.domain}</p>
                    <p><strong>目标:</strong> ${site.target}</p>
                </div>
                
                <div class="protection-section">
                    <div class="protection-item">
                        <span class="protection-label">CC防护:</span>
                        ${ccStatus}
                        <button class="toggle-protection-btn ${site.cc_protection ? 'enabled' : 'disabled'}" 
                                onclick="toggleCCProtection(${site.id})" 
                                title="${site.cc_protection ? '关闭' : '开启'}CC防护">
                            <i class="fas fa-${site.cc_protection ? 'toggle-on' : 'toggle-off'}"></i>
                        </button>
                    </div>
                    
                    <div class="protection-item">
                        <span class="protection-label">CVE防护:</span>
                        ${cveStatus}
                        <button class="toggle-protection-btn ${site.cve_protection ? 'enabled' : 'disabled'}" 
                                onclick="toggleCVEProtection(${site.id})" 
                                title="${site.cve_protection ? '关闭' : '开启'}CVE防护">
                            <i class="fas fa-${site.cve_protection ? 'toggle-on' : 'toggle-off'}"></i>
                        </button>
                    </div>
                </div>
                
                <div class="site-actions">
                    <button class="action-btn toggle" onclick="toggleSite(${site.id})" title="${toggleText}站点">
                        <i class="fas fa-${toggleIcon}"></i>
                    </button>
                    <button class="action-btn delete" onclick="deleteSite(${site.id})" title="删除站点">
                        <i class="fas fa-trash"></i>
                    </button>
                </div>
            </div>
        `;
    }).join('');
}

// 渲染CC防护记录
function renderCCRecords() {
    const tbody = document.getElementById('ccRecordsBody');
    
    if (!ccStats.recent_blocked || ccStats.recent_blocked.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    <div class="empty-content">
                        <i class="fas fa-shield-check"></i>
                        <h3>暂无封禁记录</h3>
                        <p>当前没有被CC防护拦截的IP地址</p>
                    </div>
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = ccStats.recent_blocked.map(record => `
        <tr>
            <td>
                <div class="ip-display">
                    <i class="fas fa-user"></i>
                    <span class="ip-address">${record.ip}</span>
                </div>
            </td>
            <td>
                <div class="domain-display">
                    <i class="fas fa-globe"></i>
                    ${record.domain}
                </div>
            </td>
            <td>
                <div class="date-display">
                    ${formatDate(record.blocked_at)}
                </div>
            </td>
            <td>
                <span class="status-badge blocked">
                    <i class="fas fa-ban"></i>
                    已封禁
                </span>
            </td>
            <td>
                <div class="action-buttons">
                    <button class="action-btn unblock" onclick="showUnblockModal('${record.ip}', '${record.domain}')" title="解封">
                        <i class="fas fa-unlock"></i>
                    </button>
                </div>
            </td>
        </tr>
    `).join('');
}

// 更新统计信息
function updateStats() {
    const totalSites = sites.length;
    const activeSites = sites.filter(site => site.status).length;
    const inactiveSites = totalSites - activeSites;
    const ccProtectedSites = sites.filter(site => site.cc_protection).length;

    document.getElementById('totalSites').textContent = totalSites;
    document.getElementById('activeSites').textContent = activeSites;
    document.getElementById('inactiveSites').textContent = inactiveSites;
    document.getElementById('ccProtectedSites').textContent = ccProtectedSites;
}

// 更新CC统计信息
function updateCCStats() {
    document.getElementById('totalBlocked').textContent = ccStats.total_blocked || 0;
    document.getElementById('activeBlocked').textContent = ccStats.active_blocked || 0;
}

// 过滤站点
function filterSites() {
    const searchTerm = document.getElementById('searchInput').value.toLowerCase();
    const filteredSites = sites.filter(site => 
        site.name.toLowerCase().includes(searchTerm) ||
        site.domain.toLowerCase().includes(searchTerm) ||
        site.target.toLowerCase().includes(searchTerm)
    );
    renderSites(filteredSites);
}

// 显示添加站点模态框
function showAddModal() {
    currentEditId = null;
    document.getElementById('modalTitle').textContent = '添加站点';
    document.getElementById('siteForm').reset();
    
    // 重置表单默认值
    document.getElementById('siteStatus').checked = true;
    document.getElementById('protocolHttp').checked = true; // 默认选择HTTP
    document.getElementById('ccProtection').checked = false;
    document.getElementById('ccLimit').value = 60;
    document.getElementById('ccWindow').value = 60;
    document.getElementById('ccBlockDuration').value = 300;
    
    toggleCCSettings();
    document.getElementById('siteModal').style.display = 'block';
    document.body.style.overflow = 'hidden';
}

// 编辑站点
function editSite(id) {
    const site = sites.find(s => s.id === id);
    if (!site) return;

    currentEditId = id;
    document.getElementById('modalTitle').textContent = '编辑站点';
    document.getElementById('siteId').value = site.id;
    document.getElementById('siteName').value = site.name;
    document.getElementById('siteDomain').value = site.domain;
    
    // 处理目标地址：移除http://前缀
    let targetValue = site.target;
    if (targetValue.startsWith('http://')) {
        targetValue = targetValue.substring(7);
    } else if (targetValue.startsWith('https://')) {
        targetValue = targetValue.substring(8);
    }
    document.getElementById('siteTarget').value = targetValue;
    
    document.getElementById('siteStatus').checked = site.status;
    
    // 设置协议选择
    const protocol = site.use_ssl ? 'https' : 'http';
    document.querySelector(`input[name="protocol"][value="${protocol}"]`).checked = true;
    
    // CC防护设置
    document.getElementById('ccProtection').checked = site.cc_protection || false;
    document.getElementById('ccLimit').value = site.cc_limit || 60;
    document.getElementById('ccWindow').value = site.cc_window_seconds || 60;
    document.getElementById('ccBlockDuration').value = site.cc_block_duration || 300;
    
    // CVE防护设置
    document.getElementById('cveProtection').checked = site.cve_protection || false;
    
    toggleCCSettings();
    toggleCVESettings();
    document.getElementById('siteModal').style.display = 'block';
    document.body.style.overflow = 'hidden';
}

// 切换CC防护设置显示
function toggleCCSettings() {
    const enabled = document.getElementById('ccProtection').checked;
    const settings = document.getElementById('ccSettings');
    settings.style.display = enabled ? 'block' : 'none';
    updateCCPreview();
}

// 更新CC防护预览
function updateCCPreview() {
    const enabled = document.getElementById('ccProtection').checked;
    const limit = document.getElementById('ccLimit').value;
    const window = document.getElementById('ccWindow').value;
    const blockDuration = document.getElementById('ccBlockDuration').value;
    
    const preview = document.getElementById('ccPreview');
    if (enabled) {
        const blockMinutes = Math.round(blockDuration / 60);
        preview.innerHTML = `每<strong>${window}</strong>秒内超过<strong>${limit}</strong>次请求的IP将被封禁<strong>${blockMinutes}分钟</strong>`;
        preview.className = 'cc-preview-enabled';
    } else {
        preview.innerHTML = 'CC防护已禁用，站点不会进行访问频率限制';
        preview.className = 'cc-preview-disabled';
    }
}

// 处理站点表单提交
async function handleSiteSubmit(e) {
    e.preventDefault();

    const submitBtn = e.target.querySelector('button[type="submit"]');
    const originalText = submitBtn.innerHTML;
    
    try {
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> 保存中...';
        submitBtn.disabled = true;

        // 获取协议选择
        const protocol = document.querySelector('input[name="protocol"]:checked').value;
        const targetValue = document.getElementById('siteTarget').value.trim();
        
        // 验证目标地址格式 (IP:端口)
        const targetPattern = /^[^:]+:\d+$/;
        if (!targetPattern.test(targetValue)) {
            throw new Error('目标地址格式不正确，请使用 IP地址:端口号 格式（如：192.168.1.100:3000）');
        }
        
        // 构建完整的目标地址
        const fullTarget = `${protocol}://${targetValue}`;

        const formData = {
            name: document.getElementById('siteName').value.trim(),
            domain: document.getElementById('siteDomain').value.trim(),
            target: fullTarget,
            status: document.getElementById('siteStatus').checked,
            use_ssl: protocol === 'https',
            cc_protection: document.getElementById('ccProtection').checked,
            cc_limit: parseInt(document.getElementById('ccLimit').value) || 60,
            cc_window_seconds: parseInt(document.getElementById('ccWindow').value) || 60,
            cc_block_duration: parseInt(document.getElementById('ccBlockDuration').value) || 300,
            cve_protection: document.getElementById('cveProtection').checked
        };

        // 验证输入
        if (!formData.name || !formData.domain || !formData.target) {
            throw new Error('请填写所有必填字段');
        }

        let response;
        if (currentEditId) {
            // 更新站点
            response = await fetch(`/api/sites/${currentEditId}`, {
                method: 'PUT',
                headers: getAuthHeaders(),
                body: JSON.stringify(formData)
            });
        } else {
            // 创建站点
            response = await fetch('/api/sites', {
                method: 'POST',
                headers: getAuthHeaders(),
                body: JSON.stringify(formData)
            });
        }

        if (response.ok) {
            closeModal();
            loadSites();
            showNotification(
                currentEditId ? '站点更新成功！' : '站点创建成功！', 
                'success'
            );
        } else {
            const error = await response.json();
            throw new Error(error.error || 'Failed to save site');
        }
    } catch (error) {
        console.error('Error saving site:', error);
        showNotification(error.message || '保存站点失败', 'error');
    } finally {
        submitBtn.innerHTML = originalText;
        submitBtn.disabled = false;
    }
}

// 切换站点状态
async function toggleSite(id) {
    const site = sites.find(s => s.id === id);
    if (!site) return;

    try {
        const response = await fetch(`/api/sites/${id}/toggle`, {
            method: 'POST',
            headers: getAuthHeaders()
        });

        if (response.ok) {
            loadSites();
            showNotification(
                `站点${site.status ? '已暂停' : '已启用'}`, 
                'success'
            );
        } else {
            throw new Error('Failed to toggle site status');
        }
    } catch (error) {
        console.error('Error toggling site:', error);
        showNotification('切换站点状态失败', 'error');
    }
}

// 删除站点
async function deleteSite(id) {
    const site = sites.find(s => s.id === id);
    if (!site) return;

    if (!confirm(`确定要删除站点"${site.name}"吗？\n\n此操作不可恢复，删除后该域名的代理功能将立即停止。`)) {
        return;
    }

    try {
        const response = await fetch(`/api/sites/${id}`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        });

        if (response.ok) {
            loadSites();
            showNotification('站点删除成功', 'success');
        } else {
            throw new Error('Failed to delete site');
        }
    } catch (error) {
        console.error('Error deleting site:', error);
        showNotification('删除站点失败', 'error');
    }
}

// 显示解封模态框
function showUnblockModal(ip, domain) {
    document.getElementById('unblockIP').value = ip;
    document.getElementById('unblockDomain').value = domain;
    document.getElementById('displayIP').value = ip;
    document.getElementById('displayDomain').value = domain;
    document.getElementById('unblockModal').style.display = 'block';
    document.body.style.overflow = 'hidden';
}

// 处理解封提交
async function handleUnblockSubmit(e) {
    e.preventDefault();

    const ip = document.getElementById('unblockIP').value;
    const domain = document.getElementById('unblockDomain').value;
    const submitBtn = e.target.querySelector('button[type="submit"]');
    const originalText = submitBtn.innerHTML;

    try {
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> 解封中...';
        submitBtn.disabled = true;

        const response = await fetch('/api/cc/unblock', {
            method: 'POST',
            headers: getAuthHeaders(),
            body: JSON.stringify({ ip, domain })
        });

        if (response.ok) {
            closeUnblockModal();
            loadCCStats();
            showNotification('IP解封成功', 'success');
        } else {
            const error = await response.json();
            throw new Error(error.error || 'Failed to unblock IP');
        }
    } catch (error) {
        console.error('Error unblocking IP:', error);
        showNotification(error.message || '解封IP失败', 'error');
    } finally {
        submitBtn.innerHTML = originalText;
        submitBtn.disabled = false;
    }
}

// 关闭模态框
function closeModal() {
    document.getElementById('siteModal').style.display = 'none';
    document.body.style.overflow = 'auto';
    currentEditId = null;
}

// 关闭解封模态框
function closeUnblockModal() {
    document.getElementById('unblockModal').style.display = 'none';
    document.body.style.overflow = 'auto';
}

// 显示CC统计
function showCCStats() {
    showView('cc-stats');
}

// 退出登录
function logout() {
    if (confirm('确定要退出登录吗？')) {
        localStorage.removeItem('token');
        localStorage.removeItem('username');
        window.location.href = '/login.html';
    }
}

// 格式化日期
function formatDate(dateString) {
    const date = new Date(dateString);
    const now = new Date();
    const diff = now - date;
    
    // 如果是今天
    if (diff < 24 * 60 * 60 * 1000 && date.getDate() === now.getDate()) {
        return date.toLocaleTimeString('zh-CN', {
            hour: '2-digit',
            minute: '2-digit'
        });
    }
    
    // 如果是昨天
    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    if (date.getDate() === yesterday.getDate()) {
        return '昨天 ' + date.toLocaleTimeString('zh-CN', {
            hour: '2-digit',
            minute: '2-digit'
        });
    }
    
    // 其他日期
    return date.toLocaleString('zh-CN', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit'
    });
}

// 显示加载状态
function showLoading(message = '加载中...') {
    // 可以在这里添加全局加载指示器
    console.log(message);
}

// 隐藏加载状态
function hideLoading() {
    // 隐藏加载指示器
}

// 显示通知
function showNotification(message, type = 'info', duration = 3000) {
    // 移除现有通知
    const existingNotifications = document.querySelectorAll('.notification');
    existingNotifications.forEach(n => n.remove());

    // 创建通知元素
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    
    // 设置图标
    let icon = 'fa-info-circle';
    switch (type) {
        case 'success':
            icon = 'fa-check-circle';
            break;
        case 'error':
            icon = 'fa-exclamation-circle';
            break;
        case 'warning':
            icon = 'fa-exclamation-triangle';
            break;
    }
    
    notification.innerHTML = `
        <div class="notification-content">
            <i class="fas ${icon}"></i>
            <span>${message}</span>
        </div>
        <button class="notification-close" onclick="this.parentElement.remove()">
            <i class="fas fa-times"></i>
        </button>
    `;

    // 添加到页面
    document.body.appendChild(notification);

    // 自动移除
    setTimeout(() => {
        if (notification.parentNode) {
            notification.classList.add('notification-fade-out');
            setTimeout(() => {
                notification.remove();
            }, 300);
        }
    }, duration);
}

// 添加CSS样式到页面
const notificationStyles = document.createElement('style');
notificationStyles.textContent = `
    .notification {
        position: fixed;
        top: 20px;
        right: 20px;
        min-width: 300px;
        max-width: 500px;
        padding: 16px 20px;
        border-radius: 8px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
        z-index: 10000;
        display: flex;
        align-items: center;
        justify-content: space-between;
        animation: slideInRight 0.3s ease;
        font-weight: 500;
    }
    
    .notification-success {
        background: linear-gradient(135deg, #27ae60, #2ecc71);
        color: white;
    }
    
    .notification-error {
        background: linear-gradient(135deg, #e74c3c, #c0392b);
        color: white;
    }
    
    .notification-warning {
        background: linear-gradient(135deg, #f39c12, #e67e22);
        color: white;
    }
    
    .notification-info {
        background: linear-gradient(135deg, #3498db, #2980b9);
        color: white;
    }
    
    .notification-content {
        display: flex;
        align-items: center;
        gap: 10px;
        flex: 1;
    }
    
    .notification-close {
        background: none;
        border: none;
        color: inherit;
        cursor: pointer;
        padding: 4px;
        border-radius: 4px;
        opacity: 0.8;
        transition: opacity 0.2s;
    }
    
    .notification-close:hover {
        opacity: 1;
        background: rgba(255, 255, 255, 0.1);
    }
    
    .notification-fade-out {
        animation: slideOutRight 0.3s ease;
    }
    
    @keyframes slideInRight {
        from {
            transform: translateX(100%);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }
    
    @keyframes slideOutRight {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
`;

// CVE防护相关函数
let cveStats = {};
let cveLogs = [];
let currentCVEPage = 1;

// CVE规则管理相关变量
let cveRules = [];
let cveRulesCurrentPage = 1;
let cveRulesTotalPages = 1;

// 切换CVE防护设置显示
function toggleCVESettings() {
    const checkbox = document.getElementById('cveProtection');
    const settings = document.getElementById('cveSettings');
    
    if (checkbox.checked) {
        settings.style.display = 'block';
        loadCVERulesStatus();
    } else {
        settings.style.display = 'none';
    }
}

// 加载CVE规则状态
function loadCVERulesStatus() {
    fetch('/api/cve/stats', {
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        }
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            const rulesCount = data.data.rules_count || 0;
            document.getElementById('cveRulesStatus').textContent = 
                `已加载 ${rulesCount} 条CVE防护规则`;
        }
    })
    .catch(error => {
        console.error('加载CVE规则状态失败:', error);
        document.getElementById('cveRulesStatus').textContent = '规则加载失败';
    });
}

// 加载CVE统计数据
function loadCVEStats() {
    fetch('/api/cve/stats', {
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        }
    })
    .then(response => response.json())
    .then(data => {
        // 直接使用返回的数据，不检查success字段
        cveStats = data;
        updateCVEStatsDisplay();
        loadCVELogs();
    })
    .catch(error => {
        console.error('加载CVE统计失败:', error);
        showNotification('加载CVE统计失败: ' + error.message, 'error');
    });
}

// 更新CVE统计显示
function updateCVEStatsDisplay() {
    document.getElementById('totalCVEBlocked').textContent = cveStats.total_attacks || 0;
    document.getElementById('todayCVEBlocked').textContent = cveStats.today_attacks || 0;
    document.getElementById('cveTypesCount').textContent = cveStats.top_attack_types?.length || 0;
    
    // 更新攻击类型统计
    const typesGrid = document.getElementById('cveTypesGrid');
    if (cveStats.top_attack_types && cveStats.top_attack_types.length > 0) {
        typesGrid.innerHTML = cveStats.top_attack_types.map(type => `
            <div class="cve-type-card">
                <div class="cve-type-icon">
                    <i class="fas fa-bug"></i>
                </div>
                <div class="cve-type-info">
                    <h4>${type.cve_type}</h4>
                    <p>${type.count} 次攻击</p>
                </div>
            </div>
        `).join('');
    } else {
        typesGrid.innerHTML = '<p class="no-data">暂无攻击类型数据</p>';
    }
    
    // 更新CVE类型过滤器
    const typeFilter = document.getElementById('cveTypeFilter');
    if (typeFilter) {
        typeFilter.innerHTML = '<option value="">所有类型</option>';
        if (cveStats.top_attack_types) {
            cveStats.top_attack_types.forEach(type => {
                typeFilter.innerHTML += `<option value="${type.cve_type}">${type.cve_type}</option>`;
            });
        }
    }
}

// 加载CVE攻击日志
function loadCVELogs(page = 1) {
    const search = document.getElementById('cveLogsSearch')?.value || '';
    const cveType = document.getElementById('cveTypeFilter')?.value || '';
    
    const params = new URLSearchParams({
        page: page,
        limit: 20
    });
    
    if (search) params.append('search', search);
    if (cveType) params.append('cve_type', cveType);
    
    fetch(`/api/cve/logs?${params}`, {
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        }
    })
    .then(response => response.json())
    .then(data => {
        // 直接使用返回的数据，不检查success字段
        cveLogs = data.logs || [];
        currentCVEPage = page;
        updateCVELogsDisplay();
        updateCVEPagination(data.total || 0, page, 20);
    })
    .catch(error => {
        console.error('加载CVE日志失败:', error);
        showNotification('加载CVE日志失败: ' + error.message, 'error');
    });
}

// 更新CVE日志显示
function updateCVELogsDisplay() {
    const tbody = document.getElementById('cveRecordsBody');
    
    if (cveLogs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="no-data">暂无CVE攻击记录</td></tr>';
        return;
    }
    
    tbody.innerHTML = cveLogs.map(log => {
        const attackTime = new Date(log.attack_time).toLocaleString('zh-CN');
        // 根据CVE规则的位置信息推断攻击位置
        let location = '请求路径'; // 默认值
        if (log.request_headers && log.request_headers.trim()) {
            location = '请求头';
        } else if (log.request_body && log.request_body.trim()) {
            location = '请求体';
        }
        
        return `
            <tr>
                <td>${attackTime}</td>
                <td><span class="ip-badge">${log.ip}</span></td>
                <td>${log.domain}</td>
                <td><span class="cve-type-badge">${log.cve_type}</span></td>
                <td>${location}</td>
                <td><code class="risk-string">${escapeHtml(log.risk_string)}</code></td>
                <td><span class="method-badge method-${log.request_method.toLowerCase()}">${log.request_method}</span></td>
                <td>
                    <button class="action-btn view" onclick="showCVEDetails('${log.id}')" title="查看详情">
                        <i class="fas fa-eye"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

// 获取攻击位置文本
function getLocationText(location) {
    const locationMap = {
        'request_path': '请求路径',
        'request_headers': '请求头',
        'request_body': '请求体',
        'request_params': '请求参数'
    };
    return locationMap[location] || location;
}

// 转义HTML
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// 更新CVE分页
function updateCVEPagination(total, currentPage, limit) {
    const totalPages = Math.ceil(total / limit);
    const pagination = document.getElementById('cvePagination');
    
    if (totalPages <= 1) {
        pagination.innerHTML = '';
        return;
    }
    
    let paginationHTML = '';
    
    // 上一页
    if (currentPage > 1) {
        paginationHTML += `<button class="page-btn" onclick="loadCVELogs(${currentPage - 1})">上一页</button>`;
    }
    
    // 页码
    const startPage = Math.max(1, currentPage - 2);
    const endPage = Math.min(totalPages, currentPage + 2);
    
    for (let i = startPage; i <= endPage; i++) {
        const activeClass = i === currentPage ? 'active' : '';
        paginationHTML += `<button class="page-btn ${activeClass}" onclick="loadCVELogs(${i})">${i}</button>`;
    }
    
    // 下一页
    if (currentPage < totalPages) {
        paginationHTML += `<button class="page-btn" onclick="loadCVELogs(${currentPage + 1})">下一页</button>`;
    }
    
    pagination.innerHTML = paginationHTML;
}

// 显示CVE攻击详情
function showCVEDetails(attackId) {
    // 这里可以实现显示攻击详情的模态框
    showNotification('CVE攻击详情功能开发中...', 'info');
}

// 加载CVE规则列表
function loadCVERules(page = 1) {
    const search = document.getElementById('cveRulesSearch')?.value || '';
    const typeFilter = document.getElementById('cveRuleTypeFilter')?.value || '';
    const statusFilter = document.getElementById('cveRuleStatusFilter')?.value || '';
    
    const params = new URLSearchParams({
        page: page,
        limit: 20,
        search: search,
        type: typeFilter,
        status: statusFilter
    });
    
    fetch(`/api/cve/rules?${params}`, {
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        }
    })
    .then(response => response.json())
    .then(data => {
        if (data.rules) {
            cveRules = data.rules;
            cveRulesCurrentPage = data.current_page || 1;
            cveRulesTotalPages = data.total_pages || 1;
            updateCVERulesDisplay();
            updateCVERulesPagination();
            updateCVERulesStats(data.stats);
        }
    })
    .catch(error => {
        console.error('加载CVE规则失败:', error);
        showNotification('加载CVE规则失败', 'error');
    });
}

// 更新CVE规则显示
function updateCVERulesDisplay() {
    const tbody = document.getElementById('cveRulesTableBody');
    
    if (cveRules.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="no-data">暂无CVE规则</td></tr>';
        return;
    }
    
    tbody.innerHTML = cveRules.map(rule => {
        const statusClass = rule.status === 'active' ? 'success' : 'warning';
        const statusText = rule.status === 'active' ? '启用' : '禁用';
        const statusIcon = rule.status === 'active' ? 'check-circle' : 'pause-circle';
        
        return `
            <tr>
                <td><strong>${rule.name}</strong></td>
                <td><span class="cve-type-badge">${rule.cve_type}</span></td>
                <td><span class="method-badge method-${(rule.request_type || 'all').toLowerCase()}">${rule.request_type || 'ALL'}</span></td>
                <td>${getLocationText(rule.location)}</td>
                <td><code class="risk-string">${escapeHtml(rule.risk_string)}</code></td>
                <td><span class="status-badge ${statusClass}"><i class="fas fa-${statusIcon}"></i> ${statusText}</span></td>
                <td>
                    <div class="action-buttons">
                        ${rule.status === 'active' ? 
                            `<button class="action-btn warning" onclick="toggleCVERule('${rule.id}', 'disable')" title="禁用规则">
                                <i class="fas fa-pause"></i>
                            </button>` :
                            `<button class="action-btn success" onclick="toggleCVERule('${rule.id}', 'enable')" title="启用规则">
                                <i class="fas fa-play"></i>
                            </button>`
                        }
                        <button class="action-btn danger" onclick="deleteCVERule('${rule.id}')" title="删除规则">
                            <i class="fas fa-trash"></i>
                        </button>
                        <button class="action-btn view" onclick="showCVERuleDetails('${rule.id}')" title="查看详情">
                            <i class="fas fa-eye"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

// 更新CVE规则统计
function updateCVERulesStats(stats) {
    if (stats) {
        document.getElementById('totalCVERules').textContent = stats.total || 0;
        document.getElementById('activeCVERules').textContent = stats.active || 0;
        document.getElementById('disabledCVERules').textContent = stats.disabled || 0;
        document.getElementById('cveRuleTypes').textContent = stats.types || 0;
    }
}

// 更新CVE规则分页
function updateCVERulesPagination() {
    const pagination = document.getElementById('cveRulesPagination');
    if (!pagination) return;
    
    let paginationHTML = '';
    
    // 上一页
    if (cveRulesCurrentPage > 1) {
        paginationHTML += `<button onclick="loadCVERules(${cveRulesCurrentPage - 1})" class="page-btn">上一页</button>`;
    }
    
    // 页码
    for (let i = Math.max(1, cveRulesCurrentPage - 2); i <= Math.min(cveRulesTotalPages, cveRulesCurrentPage + 2); i++) {
        const activeClass = i === cveRulesCurrentPage ? 'active' : '';
        paginationHTML += `<button onclick="loadCVERules(${i})" class="page-btn ${activeClass}">${i}</button>`;
    }
    
    // 下一页
    if (cveRulesCurrentPage < cveRulesTotalPages) {
        paginationHTML += `<button onclick="loadCVERules(${cveRulesCurrentPage + 1})" class="page-btn">下一页</button>`;
    }
    
    pagination.innerHTML = paginationHTML;
}

// 切换CVE规则状态
function toggleCVERule(ruleId, action) {
    const actionText = action === 'enable' ? '启用' : '禁用';
    
    if (!confirm(`确定要${actionText}这个CVE规则吗？`)) {
        return;
    }
    
    fetch(`/api/cve/rules/${ruleId}/${action}`, {
        method: 'POST',
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`,
            'Content-Type': 'application/json'
        }
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showNotification(`CVE规则已${actionText}`, 'success');
            loadCVERules(cveRulesCurrentPage);
        } else {
            showNotification(data.message || `${actionText}CVE规则失败`, 'error');
        }
    })
    .catch(error => {
        console.error(`${actionText}CVE规则失败:`, error);
        showNotification(`${actionText}CVE规则失败`, 'error');
    });
}

// 删除CVE规则
function deleteCVERule(ruleId) {
    if (!confirm('确定要删除这个CVE规则吗？删除后将无法恢复！')) {
        return;
    }
    
    fetch(`/api/cve/rules/${ruleId}`, {
        method: 'DELETE',
        headers: {
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        }
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showNotification('CVE规则已删除', 'success');
            loadCVERules(cveRulesCurrentPage);
        } else {
            showNotification(data.message || '删除CVE规则失败', 'error');
        }
    })
    .catch(error => {
        console.error('删除CVE规则失败:', error);
        showNotification('删除CVE规则失败', 'error');
    });
}

// 显示CVE规则详情
function showCVERuleDetails(ruleId) {
    // 这里可以实现显示规则详情的模态框
    showNotification('CVE规则详情功能开发中...', 'info');
}

// 设置CVE日志搜索和过滤
document.addEventListener('DOMContentLoaded', function() {
    // CVE日志搜索
    const cveLogsSearch = document.getElementById('cveLogsSearch');
    if (cveLogsSearch) {
        let searchTimeout;
        cveLogsSearch.addEventListener('input', function() {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => {
                loadCVELogs(1);
            }, 500);
        });
    }
    
    // CVE类型过滤
    const cveTypeFilter = document.getElementById('cveTypeFilter');
    if (cveTypeFilter) {
        cveTypeFilter.addEventListener('change', function() {
            loadCVELogs(1);
        });
    }
});

// 设置CVE规则搜索和过滤
document.addEventListener('DOMContentLoaded', function() {
    // CVE规则搜索
    const cveRulesSearch = document.getElementById('cveRulesSearch');
    if (cveRulesSearch) {
        let searchTimeout;
        cveRulesSearch.addEventListener('input', function() {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => {
                loadCVERules(1);
            }, 500);
        });
    }
    
    // CVE规则类型过滤
    const cveRuleTypeFilter = document.getElementById('cveRuleTypeFilter');
    if (cveRuleTypeFilter) {
        cveRuleTypeFilter.addEventListener('change', function() {
            loadCVERules(1);
        });
    }
    
    // CVE规则状态过滤
    const cveRuleStatusFilter = document.getElementById('cveRuleStatusFilter');
    if (cveRuleStatusFilter) {
        cveRuleStatusFilter.addEventListener('change', function() {
            loadCVERules(1);
        });
    }
    
    // CVE规则表单提交
    const cveRuleForm = document.getElementById('cveRuleForm');
    if (cveRuleForm) {
        cveRuleForm.addEventListener('submit', submitCVERule);
    }
});

// 显示添加CVE规则模态框
function showAddCVERuleModal() {
    // 重置表单
    document.getElementById('cveRuleForm').reset();
    document.getElementById('cveRuleModalTitle').textContent = '添加CVE规则';
    
    // 显示模态框
    document.getElementById('cveRuleModal').style.display = 'block';
}

// 提交CVE规则表单
function submitCVERule(event) {
    event.preventDefault();
    
    const formData = {
        name: document.getElementById('cveRuleName').value,
        cve_type: document.getElementById('cveRuleType').value,
        request_type: document.getElementById('cveRuleRequestType').value,
        location: document.getElementById('cveRuleLocation').value,
        risk_string: document.getElementById('cveRuleRiskString').value,
        status: document.getElementById('cveRuleStatus').checked ? 'active' : 'disabled'
    };
    
    fetch('/api/cve/rules', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${localStorage.getItem('token')}`
        },
        body: JSON.stringify(formData)
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showNotification('CVE规则已添加', 'success');
            closeCVERuleModal();
            loadCVERules(cveRulesCurrentPage);
        } else {
            showNotification(data.error || '添加CVE规则失败', 'error');
        }
    })
    .catch(error => {
        console.error('添加CVE规则失败:', error);
        showNotification('添加CVE规则失败', 'error');
    });
}

// 关闭CVE规则模态框
function closeCVERuleModal() {
    document.getElementById('cveRuleModal').style.display = 'none';
}



// 切换CC防护状态
async function toggleCCProtection(siteId) {
    try {
        const site = sites.find(s => s.id === siteId);
        if (!site) {
            showNotification('站点不存在', 'error');
            return;
        }
        
        const newStatus = !site.cc_protection;
        const response = await fetch(`/api/sites/${siteId}/cc-protection`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({
                enabled: newStatus,
                limit: site.cc_limit || 100,
                window_seconds: site.cc_window_seconds || 60,
                block_duration: site.cc_block_duration || 3600
            })
        });
        
        if (response.ok) {
            showNotification(`CC防护已${newStatus ? '开启' : '关闭'}`, 'success');
            loadSites(); // 重新加载站点列表
        } else {
            const error = await response.text();
            showNotification(`操作失败: ${error}`, 'error');
        }
    } catch (error) {
        console.error('切换CC防护失败:', error);
        showNotification('操作失败，请重试', 'error');
    }
}

// 切换CVE防护状态
async function toggleCVEProtection(siteId) {
    try {
        const site = sites.find(s => s.id === siteId);
        if (!site) {
            showNotification('站点不存在', 'error');
            return;
        }
        
        const newStatus = !site.cve_protection;
        const response = await fetch(`/api/sites/${siteId}/cve-protection`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({
                enabled: newStatus
            })
        });
        
        if (response.ok) {
            showNotification(`CVE防护已${newStatus ? '开启' : '关闭'}`, 'success');
            loadSites(); // 重新加载站点列表
        } else {
            const error = await response.text();
            showNotification(`操作失败: ${error}`, 'error');
        }
    } catch (error) {
        console.error('切换CVE防护失败:', error);
        showNotification('操作失败，请重试', 'error');
    }
}

document.head.appendChild(notificationStyles);
