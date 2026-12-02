# Clareia — consultório

Aplicativo responsivo para gestão de pacientes, evolução, atendimentos, agenda e financeiro.

A versão hospedada usa Supabase Auth e uma linha isolada por usuário com Row Level Security. Nenhum prontuário acompanha o código deste repositório.

## Publicação

Cloudflare Pages publica os arquivos da pasta `public`. A função `functions/api/config.js` fornece as configurações públicas do Supabase. Configure `SUPABASE_URL` e `SUPABASE_ANON_KEY` no ambiente do Pages. A chave publishable/anon é pública; nunca use uma chave `service_role` no navegador.

O primeiro acesso permite criar uma conta e entrar. Os dados só são carregados após autenticação.

## Cuidado com dados

Este app contém informações clínicas altamente sensíveis. A publicação do código não configura, por si só, um processo de backup, recuperação de conta ou conformidade. Revise as políticas de acesso e mantenha cópias de segurança antes de utilizar com registros reais.