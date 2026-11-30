/**
 * ASCENSION Chart.js Minimal Bundle
 * Lightweight charting for air-gapped deployment
 * Replaces: https://cdn.jsdelivr.net/npm/chart.js
 *
 * Supports: Line charts with dual Y-axes
 */

(function () {
    'use strict';

    class Chart {
        constructor(ctx, config) {
            this.ctx = typeof ctx === 'string' ? document.getElementById(ctx).getContext('2d') : ctx;
            this.canvas = this.ctx.canvas;
            this.config = config;
            this.type = config.type;
            this.data = config.data;
            this.options = config.options || {};

            this.resize();
            window.addEventListener('resize', () => this.resize());
            this.render();
        }

        resize() {
            const parent = this.canvas.parentElement;
            if (parent) {
                this.width = this.canvas.width = parent.offsetWidth;
                this.height = this.canvas.height = parent.offsetHeight;
                this.chartWidth = this.width - this.padding.left - this.padding.right;
                this.chartHeight = this.height - this.padding.top - this.padding.bottom;
            }
            this.render();
        }

        render() {
            this.ctx.clearRect(0, 0, this.width, this.height);

            if (this.type === 'line') {
                this.renderLineChart();
            }
        }

        renderLineChart() {
            const { labels, datasets } = this.data;
            const ctx = this.ctx;

            // Calculate scales
            const xStep = labels.length > 1 ? this.chartWidth / (labels.length - 1) : this.chartWidth;

            // Get Y scales
            const yScales = this.calculateYScales(datasets);

            // Draw background grid
            this.drawGrid(labels, yScales);

            // Draw datasets
            datasets.forEach((dataset, i) => {
                this.drawDataset(dataset, xStep, yScales, i);
            });

            // Draw legend
            this.drawLegend(datasets);

            // Draw axis labels
            this.drawAxisLabels(labels, yScales);
        }

        calculateYScales(datasets) {
            const scales = {};

            datasets.forEach(ds => {
                const yAxisID = ds.yAxisID || 'y';
                if (!scales[yAxisID]) {
                    const values = ds.data.filter(v => v !== null && v !== undefined);
                    const max = Math.max(...values);
                    const min = Math.min(...values, 0);

                    // Get options from config
                    const scaleOpts = this.options.scales?.[yAxisID] || {};
                    scales[yAxisID] = {
                        min: scaleOpts.min !== undefined ? scaleOpts.min : min,
                        max: scaleOpts.max !== undefined ? scaleOpts.max : max * 1.1,
                        position: scaleOpts.position || 'left',
                        title: scaleOpts.title?.text || ''
                    };
                }
            });

            return scales;
        }

        drawGrid(labels, yScales) {
            const ctx = this.ctx;
            const xStep = this.chartWidth / (labels.length - 1);

            ctx.strokeStyle = 'rgba(200, 200, 200, 0.3)';
            ctx.lineWidth = 1;

            // Vertical grid lines
            labels.forEach((_, i) => {
                const x = this.padding.left + i * xStep;
                ctx.beginPath();
                ctx.moveTo(x, this.padding.top);
                ctx.lineTo(x, this.height - this.padding.bottom);
                ctx.stroke();
            });

            // Horizontal grid lines
            const gridLines = 5;
            for (let i = 0; i <= gridLines; i++) {
                const y = this.padding.top + (i / gridLines) * this.chartHeight;
                ctx.beginPath();
                ctx.moveTo(this.padding.left, y);
                ctx.lineTo(this.width - this.padding.right, y);
                ctx.stroke();
            }
        }

        drawDataset(dataset, xStep, yScales, index) {
            const ctx = this.ctx;
            const yAxisID = dataset.yAxisID || 'y';
            const scale = yScales[yAxisID];
            const range = scale.max - scale.min;

            // Set styles
            ctx.strokeStyle = dataset.borderColor || '#3b82f6';
            ctx.lineWidth = 2;
            ctx.fillStyle = dataset.backgroundColor || 'transparent';

            // Handle dashed lines
            if (dataset.borderDash) {
                ctx.setLineDash(dataset.borderDash);
            } else {
                ctx.setLineDash([]);
            }

            // Draw line
            ctx.beginPath();
            dataset.data.forEach((value, i) => {
                const x = this.padding.left + i * xStep;
                const y = this.height - this.padding.bottom - ((value - scale.min) / range) * this.chartHeight;

                if (i === 0) {
                    ctx.moveTo(x, y);
                } else {
                    if (dataset.tension) {
                        // Simple curve approximation
                        const prevX = this.padding.left + (i - 1) * xStep;
                        const prevY = this.height - this.padding.bottom - ((dataset.data[i - 1] - scale.min) / range) * this.chartHeight;
                        const cpX = (prevX + x) / 2;
                        ctx.quadraticCurveTo(cpX, prevY, x, y);
                    } else {
                        ctx.lineTo(x, y);
                    }
                }
            });
            ctx.stroke();

            // Fill area if specified
            if (dataset.fill && dataset.backgroundColor !== 'transparent') {
                const lastX = this.padding.left + (dataset.data.length - 1) * xStep;
                ctx.lineTo(lastX, this.height - this.padding.bottom);
                ctx.lineTo(this.padding.left, this.height - this.padding.bottom);
                ctx.closePath();
                ctx.globalAlpha = 0.3;
                ctx.fill();
                ctx.globalAlpha = 1;
            }

            // Reset dash
            ctx.setLineDash([]);

            // Draw points
            dataset.data.forEach((value, i) => {
                const x = this.padding.left + i * xStep;
                const y = this.height - this.padding.bottom - ((value - scale.min) / range) * this.chartHeight;

                ctx.beginPath();
                ctx.arc(x, y, 4, 0, Math.PI * 2);
                ctx.fillStyle = dataset.borderColor || '#3b82f6';
                ctx.fill();
            });
        }

        drawLegend(datasets) {
            const ctx = this.ctx;
            const legendY = 15;
            let legendX = this.padding.left;

            ctx.font = '12px sans-serif';

            datasets.forEach(dataset => {
                // Draw color box
                ctx.fillStyle = dataset.borderColor || '#3b82f6';
                ctx.fillRect(legendX, legendY - 8, 16, 3);
                if (dataset.borderDash) {
                    ctx.fillStyle = '#fff';
                    ctx.fillRect(legendX + 5, legendY - 8, 6, 3);
                }

                // Draw label
                ctx.fillStyle = '#666';
                ctx.fillText(dataset.label || '', legendX + 22, legendY);
                legendX += ctx.measureText(dataset.label || '').width + 50;
            });
        }

        drawAxisLabels(labels, yScales) {
            const ctx = this.ctx;
            const xStep = this.chartWidth / (labels.length - 1);

            ctx.font = '11px sans-serif';
            ctx.fillStyle = '#666';
            ctx.textAlign = 'center';

            // X-axis labels
            labels.forEach((label, i) => {
                const x = this.padding.left + i * xStep;
                ctx.fillText(label, x, this.height - this.padding.bottom + 20);
            });

            // Y-axis labels
            Object.entries(yScales).forEach(([id, scale]) => {
                const isRight = scale.position === 'right';
                const x = isRight ? this.width - this.padding.right + 10 : this.padding.left - 10;
                const range = scale.max - scale.min;

                ctx.textAlign = isRight ? 'left' : 'right';

                for (let i = 0; i <= 5; i++) {
                    const value = scale.min + (i / 5) * range;
                    const y = this.height - this.padding.bottom - (i / 5) * this.chartHeight;
                    ctx.fillText(Math.round(value).toString(), x, y + 4);
                }

                // Axis title
                if (scale.title) {
                    ctx.save();
                    ctx.translate(isRight ? this.width - 10 : 15, this.height / 2);
                    ctx.rotate(-Math.PI / 2);
                    ctx.textAlign = 'center';
                    ctx.fillText(scale.title, 0, 0);
                    ctx.restore();
                }
            });
        }

        destroy() {
            this.ctx.clearRect(0, 0, this.width, this.height);
        }

        update() {
            this.render();
        }
    }

    // Expose to global scope
    window.Chart = Chart;
})();
