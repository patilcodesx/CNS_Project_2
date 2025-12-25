// Dashboard JavaScript - Real-time updates and interactions
class RansomwareDashboard {
    constructor() {
        this.ws = null;
        this.charts = {};
        this.initializeWebSocket();
        this.initializeCharts();
        this.startRealTimeUpdates();
    }

    initializeWebSocket() {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws`;
        
        this.ws = new WebSocket(wsUrl);
        
        this.ws.onopen = () => {
            console.log('WebSocket connected');
            this.updateWebSocketStatus(true);
        };
        
        this.ws.onmessage = (event) => {
            const data = JSON.parse(event.data);
            this.handleWebSocketMessage(data);
        };
        
        this.ws.onclose = () => {
            console.log('WebSocket disconnected');
            this.updateWebSocketStatus(false);
            // Attempt reconnect after 5 seconds
            setTimeout(() => this.initializeWebSocket(), 5000);
        };
        
        this.ws.onerror = (error) => {
            console.error('WebSocket error:', error);
            this.updateWebSocketStatus(false);
        };
    }

    updateWebSocketStatus(connected) {
        const statusElement = document.getElementById('websocketStatus');
        if (connected) {
            statusElement.classList.add('websocket-connected');
            statusElement.innerHTML = '<div class="websocket-dot"></div><span>Connected</span>';
        } else {
            statusElement.classList.remove('websocket-connected');
            statusElement.innerHTML = '<div class="websocket-dot"></div><span>Disconnected</span>';
        }
    }

    handleWebSocketMessage(data) {
        if (data.type === 'SECURITY_ALERT') {
            this.addSecurityAlert(data.data);
        } else if (data.type === 'STATUS_UPDATE') {
            this.updateSystemStatus(data.status);
        }
    }

    initializeCharts() {
        // Threat Timeline Chart
        const timelineCtx = document.getElementById('threatTimelineChart').getContext('2d');
        this.charts.timeline = new Chart(timelineCtx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Threat Level',
                    data: [],
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        beginAtZero: true,
                        max: 3,
                        ticks: {
                            callback: function(value) {
                                const levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
                                return levels[value] || '';
                            }
                        }
                    }
                }
            }
        });

        // Threat Distribution Chart
        const distributionCtx = document.getElementById('threatDistributionChart').getContext('2d');
        this.charts.distribution = new Chart(distributionCtx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: [
                        '#dc2626', '#d97706', '#2563eb', '#059669'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    }

    async startRealTimeUpdates() {
        // Update time every second
        setInterval(() => {
            document.getElementById('currentTime').textContent = new Date().toLocaleString();
        }, 1000);

        // Fetch initial data
        await this.fetchDashboardData();
        
        // Update data every 5 seconds
        setInterval(() => {
            this.fetchDashboardData();
        }, 5000);
    }

    async fetchDashboardData() {
        try {
            const response = await fetch('/api/v1/dashboard/data');
            const data = await response.json();
            this.updateDashboard(data);
        } catch (error) {
            console.error('Failed to fetch dashboard data:', error);
        }
    }

    updateDashboard(data) {
        // Update system metrics
        if (data.system_metrics) {
            document.getElementById('cpuUsage').textContent = data.system_metrics.cpu_usage + '%';
            document.getElementById('memoryUsage').textContent = data.system_metrics.memory_usage + '%';
            document.getElementById('activeProcesses').textContent = data.system_metrics.active_processes;
            document.getElementById('networkConnections').textContent = data.system_metrics.network_connections;
        }

        // Update threat summary
        if (data.threat_summary) {
            document.getElementById('criticalThreats').textContent = data.threat_summary.threat_levels.CRITICAL;
            document.getElementById('highThreats').textContent = data.threat_summary.threat_levels.HIGH;
            document.getElementById('totalAlerts').textContent = data.threat_summary.total_alerts;
        }

        // Update statistics
        if (data.dashboard_stats) {
            document.getElementById('statProcessesScanned').textContent = data.dashboard_stats.total_processes_scanned;
            document.getElementById('statThreatsDetected').textContent = data.dashboard_stats.threats_detected;
            document.getElementById('statFilesMonitored').textContent = data.dashboard_stats.files_monitored;
            document.getElementById('statNetworkAlerts').textContent = data.dashboard_stats.network_alerts;
            document.getElementById('processesBlocked').textContent = data.dashboard_stats.processes_blocked;
        }

        // Update charts
        this.updateCharts(data);
    }

    updateCharts(data) {
        // Update threat timeline
        if (data.threat_timeline) {
            const labels = data.threat_timeline.map(item => 
                new Date(item.timestamp).toLocaleTimeString()
            );
            const threatValues = data.threat_timeline.map(item => {
                const levels = { 'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3 };
                return levels[item.threat_level] || 0;
            });

            this.charts.timeline.data.labels = labels;
            this.charts.timeline.data.datasets[0].data = threatValues;
            this.charts.timeline.update();
        }

        // Update threat distribution
        if (data.threat_summary) {
            const threatLevels = data.threat_summary.threat_levels;
            this.charts.distribution.data.datasets[0].data = [
                threatLevels.CRITICAL,
                threatLevels.HIGH,
                threatLevels.MEDIUM,
                threatLevels.LOW
            ];
            this.charts.distribution.update();
        }
    }

    addSecurityAlert(alert) {
        const alertsContainer = document.getElementById('recentAlerts');
        const alertClass = `alert-${alert.threat_level?.toLowerCase() || 'low'}`;
        
        const alertElement = document.createElement('div');
        alertElement.className = `alert-item ${alertClass}`;
        alertElement.innerHTML = `
            <div><strong>${alert.type || 'ALERT'}</strong> - ${alert.description || alert.message || 'Security event detected'}</div>
            <div class="alert-time">${new Date().toLocaleString()}</div>
        `;

        // Add to top
        alertsContainer.insertBefore(alertElement, alertsContainer.firstChild);

        // Keep only last 10 alerts
        while (alertsContainer.children.length > 10) {
            alertsContainer.removeChild(alertsContainer.lastChild);
        }

        // Show notification for high/critical alerts
        if (alert.threat_level === 'HIGH' || alert.threat_level === 'CRITICAL') {
            this.showAlertNotification(alert);
        }
    }

    showAlertNotification(alert) {
        if (Notification.permission === 'granted') {
            new Notification('Security Alert', {
                body: `${alert.type}: ${alert.description || 'Threat detected'}`,
                icon: '/static/images/shield-alert.png'
            });
        }
    }

    updateSystemStatus(status) {
        // Update system status if needed
        console.log('System status update:', status);
    }
}

// API Functions
async function scanProcesses() {
    try {
        const response = await fetch('/api/v1/detect/ml-scan', { method: 'GET' });
        const result = await response.json();
        Swal.fire('Scan Complete', `Scanned ${result.total_processes_scanned} processes`, 'success');
    } catch (error) {
        Swal.fire('Error', 'Failed to scan processes', 'error');
    }
}

async function scanNetwork() {
    try {
        const response = await fetch('/api/v1/network/scan', { method: 'GET' });
        const result = await response.json();
        Swal.fire('Network Scan', `Found ${result.critical_findings} critical issues`, 'info');
    } catch (error) {
        Swal.fire('Error', 'Failed to scan network', 'error');
    }
}

async function validateZeroTrust() {
    try {
        const response = await fetch('/api/v1/zero-trust/validate-all', { method: 'GET' });
        const result = await response.json();
        Swal.fire('Zero-Trust Check', `Blocked ${result.blocked_processes} processes`, 'warning');
    } catch (error) {
        Swal.fire('Error', 'Failed to validate Zero-Trust', 'error');
    }
}

async function isolateNetwork() {
    try {
        const response = await fetch('/api/v1/network/isolate', { method: 'POST' });
        const result = await response.json();
        if (result.success) {
            Swal.fire('Network Isolated', 'System is now isolated from network', 'warning');
        } else {
            Swal.fire('Error', result.error || 'Failed to isolate network', 'error');
        }
    } catch (error) {
        Swal.fire('Error', 'Failed to isolate network', 'error');
    }
}

async function restoreNetwork() {
    try {
        const response = await fetch('/api/v1/network/restore', { method: 'POST' });
        const result = await response.json();
        if (result.success) {
            Swal.fire('Network Restored', 'Network connectivity restored', 'success');
        } else {
            Swal.fire('Error', result.error || 'Failed to restore network', 'error');
        }
    } catch (error) {
        Swal.fire('Error', 'Failed to restore network', 'error');
    }
}

// Request notification permission
if ('Notification' in window) {
    Notification.requestPermission();
}

// Initialize dashboard when page loads
document.addEventListener('DOMContentLoaded', () => {
    window.dashboard = new RansomwareDashboard();
});
