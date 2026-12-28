package modules

import "caly/internal/core"

func BuildDefaultRegistry() *core.Registry {
	reg := core.NewRegistry()
	for _, m := range []core.Module{
		&DnsMailModule{},
		&DnsWordlistModule{},
		&TlsCheckModule{},
		&HttpHeadersModule{},
		&HttpsRedirectModule{},
		&HttpMethodsModule{},
		&ExposedPathsModule{},
		&OpenApiAuditModule{},
		&TechFingerprintModule{},
		&WebFormsModule{},
		&SubdomainsModule{},
		&PortScanModule{},
		&RepoSecretsModule{},
		&LocalSastModule{},
	} {
		_ = reg.Register(m)
	}
	return reg
}
