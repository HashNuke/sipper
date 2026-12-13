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

  # RFC 3261 §25.1 hostname, RFC 9525 §6.1 DNS reference identity.
  @doc false
  @spec dns_name(binary()) :: {:ok, binary()} | :error
  def dns_name(host) do
    name = String.replace_suffix(host, ".", "")
    labels = String.split(name, ".")

    if byte_size(name) <= 253 and Regex.match?(~r/\A[A-Za-z]/, List.last(labels)) and
         Enum.all?(labels, &valid_label?/1) do
      {:ok, String.downcase(name, :ascii)}
    else
      :error
    end
  end

  @spec valid_label?(binary()) :: boolean()
  defp valid_label?(label) do
    byte_size(label) in 1..63 and
      Regex.match?(~r/\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\z/, label)
  end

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
  @spec authorize(binary(), binary()) :: :ok | error()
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
    sip = Enum.filter(identities, &match?({:sip, _host}, &1))
    candidates = if sip == [], do: Enum.filter(identities, &match?({:dns, _host}, &1)), else: sip

    reference = normalize(reference)

    if reference != "" and
         Enum.any?(candidates, fn {_kind, presented} ->
           match_host?(reference, presented)
         end) do
      :ok
    else
      {:error, :tls_identity}
    end
  end

  @doc "True when a presented DNS name exactly matches the reference."
  @spec match_host?(binary(), binary()) :: boolean()
  def match_host?(reference, presented) when is_binary(reference) and is_binary(presented) do
    presented = normalize(presented)
    reference == presented and valid_name?(presented)
  end

  def match_host?(_reference, _presented), do: false

  @doc """
  True when the next hop is allowed for the request.

  A secure request requires TLS. A plain request has no additional restriction
  at this reducer.
  """
  @spec secure_route?(boolean(), Sipper.Discovery.transport()) :: boolean()
  def secure_route?(true, :tls), do: true
  def secure_route?(true, _transport), do: false
  def secure_route?(false, _transport), do: true

  @spec plain_cert(binary() | tuple()) :: tuple()
  defp plain_cert(der) when is_binary(der), do: :public_key.pkix_decode_cert(der, :plain)

  defp plain_cert({:OTPCertificate, _tbs, _algorithm, _signature} = otp) do
    :public_key.pkix_decode_cert(:public_key.pkix_encode(:OTPCertificate, otp, :otp), :plain)
  end

  @spec sip_identity(term()) :: identity() | nil
  defp sip_identity(uri) do
    uri = to_binary(uri)

    with true <- String.contains?(uri, ":"),
         [scheme, rest] <- :binary.split(uri, ":"),
         true <- String.downcase(to_binary(scheme)) == "sip",
         false <- String.contains?(rest, "@"),
         host when host != "" <- host_part(rest) do
      {:sip, host}
    else
      _other -> nil
    end
  end

  @spec host_part(binary()) :: binary()
  defp host_part(rest) do
    rest
    |> String.split([";", "?", "#"], parts: 2)
    |> hd()
    |> String.split(":", parts: 2)
    |> hd()
  end

  @spec valid_name?(binary()) :: boolean()
  defp valid_name?(name) do
    name != "" and not String.contains?(name, "*") and not String.starts_with?(name, ".") and
      not String.ends_with?(name, ".")
  end

  @spec normalize(binary()) :: binary()
  defp normalize(name) when is_binary(name),
    do: name |> String.trim_trailing(".") |> String.downcase()

  defp normalize(name), do: name |> to_string() |> String.trim_trailing(".") |> String.downcase()

  @spec to_binary(term()) :: binary()
  defp to_binary(value) when is_binary(value), do: value
  defp to_binary(value) when is_list(value), do: List.to_string(value)
  defp to_binary(value), do: to_string(value)
end
