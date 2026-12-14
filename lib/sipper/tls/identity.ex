defmodule Sipper.TLS.Identity do
  @moduledoc """
  SIP service identity checks for TLS peers.

  RFC 5922 sections 7.1-7.3: extract `sip:` URI identities without userinfo
  first, otherwise dNSName identities. Compare the complete DNS name component
  of the original service case-insensitively. Never match suffixes or
  wildcards. Do not fall back to the subject CN.

  RFC 5630 section 5.1.1: a secure route never downgrades to a plaintext hop.
  """

  @type identity :: {:sip, binary()} | {:dns, binary()}
  @type error :: {:error, :tls_identity}

  # RFC 5922 §7.3 and RFC 9525 §6.1. Select the logical service before
  # resolution. A numeric socket or SRV target never supplies the name.
  @doc false
  @spec reference_service(binary(), binary() | nil) :: binary()
  def reference_service(target, nil), do: target
  def reference_service(_target, proxy), do: proxy

  @doc """
  Extracts acceptable SIP identities from a DER certificate.

  Returns only `sip:` URI hosts when at least one valid URI identity exists,
  otherwise dNSName values. A missing subjectAltName yields an empty list; the
  CN field is never used.
  """
  @spec identities(binary() | tuple()) :: [identity()]
  def identities(cert) do
    with {:Certificate, tbs, _algorithm, _signature} <- plain_cert(cert),
         extensions when is_list(extensions) <- elem(tbs, 10),
         {:Extension, _oid, _critical, value} <-
           Enum.find(extensions, fn
             {:Extension, oid, _critical, _value} -> oid == {2, 5, 29, 17}
             _other -> false
           end),
         names when is_list(names) <- :public_key.der_decode(:SubjectAltName, value) do
      sip =
        for {:uniformResourceIdentifier, uri} <- names, identity = sip_identity(uri), do: identity

      dns = for {:dNSName, name} <- names, do: {:dns, to_binary(name)}

      if sip == [], do: dns, else: sip
    else
      _other -> []
    end
  rescue
    _error -> []
  end

  @doc "Authorizes a DER certificate against the original service domain."
  @spec authorize(binary() | tuple(), binary()) :: :ok | error()
  def authorize(der, reference) when is_binary(reference) do
    authorize_identities(identities(der), reference)
  end

  @doc """
  Authorizes a presented identity list against `reference`.

  A `sip:` identity is compared by its host component. A dNSName is used only
  when no `sip:` identity is present. Wildcards and suffixes never match.
  """
  @spec authorize_identities([identity()], binary()) :: :ok | error()
  def authorize_identities(identities, reference) when is_list(identities) do
    {sip, dns} = Enum.split_with(identities, &match?({:sip, _}, &1))
    matches = fn {_, name} -> match_host?(reference, name) end
    authorization(sip != [], Enum.any?(sip, matches), Enum.any?(dns, matches))
  end

  @doc false
  @spec authorization(boolean(), boolean(), boolean()) :: :ok | error()
  def authorization(true, true, _), do: :ok
  def authorization(false, _, true), do: :ok
  def authorization(_, _, _), do: {:error, :tls_identity}

  @doc "True when a presented DNS name exactly matches the reference."
  @spec match_host?(binary(), binary()) :: boolean()
  def match_host?(reference, presented) when is_binary(reference) and is_binary(presented) do
    with {:ok, host} when is_binary(host) <- Sipper.Credential.normalize_host(reference),
         {:ok, name} when is_binary(name) <- Sipper.Credential.normalize_host(presented) do
      identity_equal?(host, name)
    else
      _ -> false
    end
  end

  def match_host?(_reference, _presented), do: false

  @doc false
  @spec identity_equal?(binary(), binary()) :: boolean()
  def identity_equal?(reference, presented), do: reference == presented

  @doc """
  True when the next hop is allowed for the request.

  A secure request requires TLS. A plain request has no additional restriction
  at this reducer.
  """
  @spec secure_route?(boolean(), Sipper.Discovery.transport()) :: boolean()
  def secure_route?(true, transport), do: transport == :tls
  def secure_route?(false, _transport), do: true

  @spec plain_cert(binary() | tuple()) :: tuple()
  defp plain_cert(der) when is_binary(der), do: :public_key.pkix_decode_cert(der, :plain)

  defp plain_cert({:OTPCertificate, _tbs, _algorithm, _signature} = otp) do
    :public_key.pkix_decode_cert(:public_key.pkix_encode(:OTPCertificate, otp, :otp), :plain)
  end

  # RFC 3261 §25.1. Only a userless SIP URI can supply a domain.
  # Check the parameter and header syntax before discarding them.
  @parameter ~S"(?:[a-zA-Z0-9_!~*'.()\[\]/:&+$-]|%[0-9A-Fa-f]{2})+"
  @field ~S"(?:[a-zA-Z0-9_!~*'.()\[\]/?:+$-]|%[0-9A-Fa-f]{2})"
  @header "#{@field}+=#{@field}*"
  @service ~r"\Asip:[a-z0-9.-]+(?::[0-9]+)?(?:;#{@parameter}(?:=#{@parameter})?)*(?:\?#{@header}(?:&#{@header})*)?\z"i

  @spec sip_identity(term()) :: identity() | nil
  defp sip_identity(uri) do
    value = to_binary(uri)

    with true <- Regex.match?(@service, value),
         %Sipper.URI{scheme: "sip", user: nil, host: host} <- Sipper.URI.parse(value),
         {:ok, name} when is_binary(name) <- Sipper.Credential.normalize_host(host) do
      {:sip, host}
    else
      _ -> nil
    end
  end

  @spec to_binary(term()) :: binary()
  defp to_binary(value) when is_binary(value), do: value
  defp to_binary(value) when is_list(value), do: List.to_string(value)
  defp to_binary(value), do: to_string(value)
end
