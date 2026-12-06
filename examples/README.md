# Examples

These files contain obviously fake values. Copy the folder into a new repository and try hush there, not inside the HushEncrypt repository.

bash:

```sh
cp -r examples ~/hush-demo
cd ~/hush-demo
git init
hush init
```

PowerShell:

```powershell
Copy-Item -Recurse examples $HOME\hush-demo
Set-Location $HOME\hush-demo
git init
hush init
```

Then protect a file, for example:

```sh
hush add .env
git commit -m "Protect .env"
```

The files are `.env`, `appsettings.Production.json`, `config/application-prod.yml`, `terraform.tfvars`, `k8s/secret.yaml`, and `.npmrc`.
