export default function PageContainer({ children, maxWidth = 700 }) {
    return (
        <div
            style={{
                maxWidth,
                margin: '40px auto',
                padding: '0 16px',
                fontFamily: 'system-ui',
            }}
        >
            {children}
        </div>
    )
}