defmodule Sipper.TLS.Policy do
  @moduledoc false

  @type mode :: :tls13 | :compatible | :post_quantum

  @spec validate(keyword()) :: {:ok, mode()} | :unavailable | :error
  def validate(tls) do
    allow = Keyword.get(tls, :allow_tls_1_2, false)
    requirement = Keyword.fetch(tls, :post_quantum)
    available = requirement == {:ok, :required} and available?()

    case select(allow, requirement, available) do
      :error when requirement == {:ok, :required} and allow == false and not available ->
        :unavailable

      :error ->
        :error

      mode ->
        {:ok, mode}
    end
  end

  @doc false
  @spec select(term(), term(), term()) :: mode() | :error
  def select(false, {:ok, :required}, true), do: :post_quantum
  def select(false, :error, _), do: :tls13
  def select(true, :error, _), do: :compatible
  def select(_, _, _), do: :error

  @spec available?() :: boolean()
  defp available? do
    :mlkem1024 in :ssl.groups() and :mldsa87 in :crypto.supports(:public_keys) and
      :aes_256_gcm in :crypto.supports(:ciphers) and :sha384 in :crypto.supports(:hashs)
  end

  @spec versions(term()) :: [:"tlsv1.3" | :"tlsv1.2"]
  def versions(true), do: [:"tlsv1.3", :"tlsv1.2"]
  def versions(_), do: [:"tlsv1.3"]

  # RFC 9325 §§3–4 and RFC 10015. Negotiate once, with forward secrecy and AEAD.
  @spec options(mode()) :: keyword()
  def options(:compatible) do
    ciphers =
      for %{key_exchange: exchange, cipher: cipher} = suite <-
            :ssl.cipher_suites(:default, :"tlsv1.3"),
          exchange == :any or
            (exchange in [:ecdhe_rsa, :ecdhe_ecdsa] and cipher in [:aes_128_gcm, :aes_256_gcm]),
          do: suite

    [
      versions: versions(true),
      ciphers: ciphers,
      session_tickets: :disabled,
      reuse_sessions: false,
      secure_renegotiate: true
    ]
  end

  def options(:tls13), do: [versions: versions(false), session_tickets: :disabled]

  # draft-becker-cnsa2-tls-profile-07 §§5–8. Leave cryptography to OTP.
  def options(:post_quantum) do
    [
      versions: versions(false),
      session_tickets: :disabled,
      supported_groups: [:mlkem1024],
      signature_algs: [:mldsa87],
      signature_algs_cert: [:mldsa87],
      ciphers: [%{key_exchange: :any, cipher: :aes_256_gcm, mac: :aead, prf: :sha384}]
    ]
  end
end
