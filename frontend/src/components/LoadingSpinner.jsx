export default function LoadingSpinner({ label = 'Loading...' }) {
    return (
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', padding: 48, color: '#666' }}>
            <div
                style={{
                    width: 32,
                    height: 32,
                    border: '3px solid #e0e0e0',
                    borderTopColor: '#1d4ed8',
                    borderRadius: '50%',
                    animation: 'spin 0.8s linear infinite',
                }}
            />
            <p style={{ marginTop: 12 }}>{label}</p>
            <style>{`
        @keyframes spin {
          to { transform: rotate(360deg); }
        }
      `}</style>
        </div>
    )
}