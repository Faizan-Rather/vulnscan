export default function ErrorBanner({ message }) {
    if (!message) return null
    return (
        <div
            style={{
                background: '#fef2f2',
                border: '1px solid #fecaca',
                color: '#b91c1c',
                padding: '10px 14px',
                borderRadius: 6,
                marginBottom: 16,
            }}
        >
            {message}
        </div>
    )
}