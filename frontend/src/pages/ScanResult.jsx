import { useEffect, useRef, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { getScan } from '../api/scans'
import FindingsTable from '../components/FindingsTable'
import SeverityChart from '../components/SeverityChart'
import LoadingSpinner from '../components/LoadingSpinner'
import ErrorBanner from "../components/ErrorBanner.jsx";
import PageContainer from '../components/PageContainer'
export default function ScanResult() {
    const { id } = useParams()
    const [scan, setScan] = useState(null)
    const [error, setError] = useState('')
    const intervalRef = useRef(null)

    async function poll() {
        try {
            const data = await getScan(id)
            setScan(data)
            if (data.status === 'COMPLETED' || data.status === 'FAILED') {
                clearInterval(intervalRef.current)
            }
        } catch {
            setError('Could not load scan')
            clearInterval(intervalRef.current)
        }
    }

    useEffect(() => {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        poll()
        intervalRef.current = setInterval(poll, 2000)
        return () => clearInterval(intervalRef.current)
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [id])

    if (error) return (
        <div style={{ padding: 32 }}>
            <ErrorBanner message={error} />
        </div>
    )
    if (!scan) return <LoadingSpinner label="Loading scan..." />

    return (
        <PageContainer maxWidth={900}>
            <Link to={`/projects/${scan.projectId}`}>&larr; Back to project</Link>
            <h1>Scan #{scan.id}</h1>
            <p>
                Status: <strong>{scan.status}</strong>
                {scan.status === 'RUNNING' || scan.status === 'PENDING' ? ' (checking every 2 seconds...)' : ''}
            </p>

            {scan.riskScore != null && <p>Risk score: <strong>{scan.riskScore}</strong> / 100</p>}

            {scan.status === 'FAILED' && (
                <p style={{ color: 'red' }}>Error: {scan.errorMessage || 'Unknown error'}</p>
            )}

            <SeverityChart summary={scan.summary} />

            {scan.status === 'COMPLETED' && <FindingsTable scanId={scan.id} />}
        </PageContainer>
    )
}