# ThreatFlux - Complete Setup Script
# Run this after installing dependencies

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ThreatFlux - Automated Setup Script" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# Step 1: Validate Dataset
Write-Host "[Step 1/4] Validating dataset..." -ForegroundColor Yellow
python validate_dataset.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Dataset validation failed!" -ForegroundColor Red
    Write-Host "Please ensure data/dataset.csv exists" -ForegroundColor Red
    exit 1
}
Write-Host ""

# Ask user to confirm Supabase setup
Write-Host "[Step 2/4] Supabase Setup" -ForegroundColor Yellow
Write-Host "Have you run supabase_setup.sql in your Supabase SQL Editor? (y/n)" -ForegroundColor Cyan
$supabaseReady = Read-Host

if ($supabaseReady -ne 'y' -and $supabaseReady -ne 'Y') {
    Write-Host ""
    Write-Host "Please complete Supabase setup:" -ForegroundColor Yellow
    Write-Host "1. Go to: https://xaypdheovmizuqhevyvp.supabase.co" -ForegroundColor White
    Write-Host "2. Navigate to SQL Editor" -ForegroundColor White
    Write-Host "3. Copy and run: supabase_setup.sql" -ForegroundColor White
    Write-Host "4. Re-run this script" -ForegroundColor White
    exit 0
}
Write-Host ""

# Step 3: Train Models
Write-Host "[Step 3/4] Training ML models..." -ForegroundColor Yellow
Write-Host "This will take 5-15 minutes depending on your CPU" -ForegroundColor Gray
Write-Host ""
python train_cicids2017.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Model training failed!" -ForegroundColor Red
    exit 1
}
Write-Host ""

# Step 4: Test Model
Write-Host "[Step 4/4] Testing trained model..." -ForegroundColor Yellow
python test_model.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Model testing failed!" -ForegroundColor Red
    exit 1
}
Write-Host ""

# Success!
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  ✓ Setup Complete!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  1. Start dashboard: python app.py" -ForegroundColor White
Write-Host "  2. Open browser: http://127.0.0.1:5000" -ForegroundColor White
Write-Host "  3. Generate demo data (optional):" -ForegroundColor White
Write-Host "     curl -X POST http://127.0.0.1:5000/api/demo/generate -H ""Content-Type: application/json"" -d ""{\"count\": 50}""" -ForegroundColor Gray
Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""

# Ask if user wants to start the dashboard
Write-Host "Start the dashboard now? (y/n)" -ForegroundColor Cyan
$startDashboard = Read-Host

if ($startDashboard -eq 'y' -or $startDashboard -eq 'Y') {
    Write-Host ""
    Write-Host "Starting ThreatFlux dashboard..." -ForegroundColor Yellow
    Write-Host "Press Ctrl+C to stop" -ForegroundColor Gray
    Write-Host ""
    python app.py
}
