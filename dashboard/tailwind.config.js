/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        danger: '#ef4444',
        warning: '#f59e0b',
        success: '#10b981',
        info: '#3b82f6',
        dark: {
          900: '#0a0a0f',
          800: '#12121a',
          700: '#1a1a2e',
          600: '#16213e',
        },
        neon: {
          cyan: '#00f5ff',
          pink: '#ff00ff',
          green: '#00ff41',
          purple: '#b400ff',
          yellow: '#ffe600',
          red: '#ff003c',
          blue: '#0088ff',
        },
      },
      fontFamily: {
        cyber: ['Rajdhani', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'glow': 'glow 2s ease-in-out infinite alternate',
        'slide-up': 'slideUp 0.5s ease-out',
        'slide-down': 'slideDown 0.3s ease-out',
        'fade-in': 'fadeIn 0.5s ease-out',
        'count-up': 'countUp 0.6s ease-out',
        'shimmer': 'shimmer 2s infinite linear',
        'float': 'float 3s ease-in-out infinite',
        'glitch': 'glitch 3s infinite',
        'glitch-fast': 'glitch 0.8s infinite',
        'scanline': 'scanline 8s linear infinite',
        'neon-pulse': 'neonPulse 2s ease-in-out infinite alternate',
        'neon-pulse-fast': 'neonPulse 1s ease-in-out infinite alternate',
        'data-stream': 'dataStream 4s linear infinite',
        'hologram': 'hologram 3s ease-in-out infinite',
        'border-dance': 'borderDance 3s linear infinite',
        'flicker': 'flicker 0.15s infinite',
        'cyber-slide': 'cyberSlide 0.6s cubic-bezier(0.16, 1, 0.3, 1)',
        'matrix-rain': 'matrixRain 1.5s linear infinite',
        'glow-pulse': 'glowPulse 1.5s ease-in-out infinite alternate',
        'typing': 'typing 2s steps(20)',
      },
      keyframes: {
        glow: {
          '0%': { boxShadow: '0 0 5px rgba(59, 130, 246, 0.3), 0 0 10px rgba(59, 130, 246, 0.1)' },
          '100%': { boxShadow: '0 0 10px rgba(59, 130, 246, 0.5), 0 0 20px rgba(59, 130, 246, 0.2), 0 0 40px rgba(59, 130, 246, 0.1)' },
        },
        slideUp: {
          '0%': { transform: 'translateY(20px)', opacity: '0' },
          '100%': { transform: 'translateY(0)', opacity: '1' },
        },
        slideDown: {
          '0%': { transform: 'translateY(-10px)', opacity: '0' },
          '100%': { transform: 'translateY(0)', opacity: '1' },
        },
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        shimmer: {
          '0%': { backgroundPosition: '-200% 0' },
          '100%': { backgroundPosition: '200% 0' },
        },
        float: {
          '0%, 100%': { transform: 'translateY(0)' },
          '50%': { transform: 'translateY(-5px)' },
        },
        glitch: {
          '0%, 90%, 100%': { transform: 'translate(0)', opacity: '1' },
          '92%': { transform: 'translate(-2px, 1px) skewX(-1deg)', opacity: '0.8' },
          '94%': { transform: 'translate(2px, -1px) skewX(1deg)', opacity: '0.9' },
          '96%': { transform: 'translate(-1px, 2px) skewX(-0.5deg)', opacity: '0.85' },
          '98%': { transform: 'translate(1px, -1px) skewX(0.5deg)', opacity: '0.95' },
        },
        scanline: {
          '0%': { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(100vh)' },
        },
        neonPulse: {
          '0%': { opacity: '0.6', filter: 'brightness(0.8)' },
          '100%': { opacity: '1', filter: 'brightness(1.2)' },
        },
        dataStream: {
          '0%': { transform: 'translateY(-100%)', opacity: '0' },
          '10%': { opacity: '1' },
          '90%': { opacity: '1' },
          '100%': { transform: 'translateY(100%)', opacity: '0' },
        },
        hologram: {
          '0%, 100%': { opacity: '0.8', filter: 'hue-rotate(0deg) brightness(0.9)' },
          '25%': { opacity: '1', filter: 'hue-rotate(5deg) brightness(1.1)' },
          '50%': { opacity: '0.85', filter: 'hue-rotate(-3deg) brightness(0.95)' },
          '75%': { opacity: '0.95', filter: 'hue-rotate(2deg) brightness(1.05)' },
        },
        borderDance: {
          '0%, 100%': { borderColor: 'rgba(0, 245, 255, 0.3)' },
          '25%': { borderColor: 'rgba(255, 0, 255, 0.3)' },
          '50%': { borderColor: 'rgba(0, 255, 65, 0.3)' },
          '75%': { borderColor: 'rgba(180, 0, 255, 0.3)' },
        },
        flicker: {
          '0%, 100%': { opacity: '1' },
          '41%': { opacity: '1' },
          '42%': { opacity: '0.7' },
          '43%': { opacity: '1' },
          '45%': { opacity: '0.85' },
          '46%': { opacity: '1' },
        },
        cyberSlide: {
          '0%': { transform: 'translateX(-20px) scale(0.95)', opacity: '0' },
          '100%': { transform: 'translateX(0) scale(1)', opacity: '1' },
        },
        matrixRain: {
          '0%': { transform: 'translateY(-10px)', opacity: '0' },
          '10%': { opacity: '1' },
          '90%': { opacity: '1' },
          '100%': { transform: 'translateY(10px)', opacity: '0' },
        },
        glowPulse: {
          '0%': { boxShadow: '0 0 5px rgba(0, 245, 255, 0.2), 0 0 10px rgba(0, 245, 255, 0.1)' },
          '100%': { boxShadow: '0 0 20px rgba(0, 245, 255, 0.4), 0 0 40px rgba(0, 245, 255, 0.2), 0 0 60px rgba(0, 245, 255, 0.1)' },
        },
        typing: {
          '0%': { width: '0' },
          '100%': { width: '100%' },
        },
      },
      backdropBlur: {
        xs: '2px',
      },
    },
  },
  plugins: [],
};
