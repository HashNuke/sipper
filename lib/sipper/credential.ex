defmodule Sipper.Credential do
  @moduledoc """
  Managed credential metadata with an environment locator.

  The struct never contains a password. The private holder resolves the
  locator when signing. Legacy raw-client credentials remain separate.
  """

  @enforce_keys [:scope, :realm, :username, :source]
  defstruct [:scope, :realm, :username, :service, :source]

  @type scope :: :origin | :proxy
  @type source :: {:env, binary()}
  @type t :: %__MODULE__{
          scope: scope(),
          realm: binary(),
          username: binary(),
          service: binary() | nil,
          source: source()
        }

  @spec new(keyword() | map()) :: {:ok, t()} | {:error, :invalid_credential}
  def new(opts) when is_list(opts) do
    if Keyword.keyword?(opts), do: new(Map.new(opts)), else: {:error, :invalid_credential}
  end

  def new(%{} = opts) do
    allowed = [:scope, :realm, :username, :service, :source]

    with true <- Map.keys(opts) -- allowed == [],
         scope when scope in [:origin, :proxy] <- Map.get(opts, :scope),
         realm when is_binary(realm) and realm != "" <- Map.get(opts, :realm),
         username when is_binary(username) and username != "" <- Map.get(opts, :username),
         service when is_binary(service) <- Map.get(opts, :service),
         true <- valid_service?(service),
         {:env, variable} when is_binary(variable) and variable != "" <-
           Map.get(opts, :source) do
      {:ok,
       %__MODULE__{
         scope: scope,
         realm: realm,
         username: username,
         service: service,
         source: {:env, variable}
       }}
    else
      _other -> {:error, :invalid_credential}
    end
  end

  def new(_opts), do: {:error, :invalid_credential}

  @doc false
  @spec strict_host?(binary()) :: boolean()
  def strict_host?(host) when is_binary(host) do
    if Regex.match?(~r/^[0-9.]+$/, host) do
      strict_ip?(host)
    else
      valid_dns_name?(host)
    end
  end

  @spec strict_ip?(binary()) :: boolean()
  defp strict_ip?(host) do
    case String.split(host, ".", parts: 4) do
      [a, b, c, d] ->
        Enum.all?([a, b, c, d], &strict_octet?/1)

      _other ->
        false
    end
  end

  @spec strict_octet?(binary()) :: boolean()
  defp strict_octet?("0"), do: true

  defp strict_octet?(value) do
    case Integer.parse(value) do
      {number, ""} -> number in 1..255 and not String.starts_with?(value, "0")
      _other -> false
    end
  end

  @spec valid_dns_name?(binary()) :: boolean()
  defp valid_dns_name?(host) do
    trimmed =
      if String.ends_with?(host, "."), do: String.trim_trailing(host, "."), else: host

    trimmed != "" and not String.ends_with?(trimmed, ".") and String.length(trimmed) <= 253 and
      trimmed
      |> String.split(".")
      |> Enum.all?(&valid_label?/1)
  end

  @spec valid_label?(binary()) :: boolean()
  defp valid_label?(label) do
    label != "" and String.length(label) <= 63 and
      Regex.match?(~r/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/, label)
  end

  @spec valid_service?(binary()) :: boolean()
  defp valid_service?(service) do
    case Sipper.URI.parse(service) do
      %Sipper.URI{
        scheme: scheme,
        host: host,
        user: nil,
        password: nil,
        params: [],
        headers: []
      }
      when scheme in ["sip", "sips"] and host != "" ->
        strict_host?(host)

      _other ->
        false
    end
  end

  @doc "Validates a credential struct, including one built by hand."
  @spec valid?(term()) :: boolean()
  def valid?(%__MODULE__{} = credential) do
    case new(Map.from_struct(credential)) do
      {:ok, _credential} -> true
      {:error, :invalid_credential} -> false
    end
  end

  def valid?(_credential), do: false

  @spec new!(keyword() | map()) :: t()
  def new!(opts) do
    case new(opts) do
      {:ok, credential} -> credential
      {:error, :invalid_credential} -> raise ArgumentError, "invalid managed credential"
    end
  end
end
