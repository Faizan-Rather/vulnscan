export default function EmptyState({ title, message, action }) {
    return (
        <div style={{ textAlign: 'center', padding: 48, color: '#666' }}>
            <h3 style={{ color: '#333', marginBottom: 8 }}>{title}</h3>
            <p>{message}</p>
            {action && <div style={{ marginTop: 16 }}>{action}</div>}
        </div>
    )
}