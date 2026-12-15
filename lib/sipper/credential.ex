defmodule Sipper.Credential do
  @moduledoc """
  Managed credential metadata with a password locator.

  The struct never contains a password. The private holder resolves the
  locator when signing. Legacy raw-client credentials remain separate.
  """

  @derive {Inspect, only: [:scope]}
  @enforce_keys [:scope, :realm, :username, :service, :source]
  defstruct [:scope, :realm, :username, :service, :source]

  @type scope :: :origin | :proxy
  @type source :: {:env, binary()} | {:resolver, module(), binary()}
  @type service_host :: :inet.ip_address() | binary()
  @type service_key :: {:sip | :sips, service_host(), :default | 1..65_535}
  @type t :: %__MODULE__{
          scope: scope(),
          realm: binary(),
          username: binary(),
          service: binary(),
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
         true <- valid_text?(realm) and valid_text?(username),
         service when is_binary(service) <- Map.get(opts, :service),
         true <- valid_service?(service),
         source = Map.get(opts, :source),
         true <- valid_source?(source) do
      {:ok,
       %__MODULE__{
         scope: scope,
         realm: realm,
         username: username,
         service: service,
         source: source
       }}
    else
      _other -> {:error, :invalid_credential}
    end
  end

  def new(_opts), do: {:error, :invalid_credential}

  @spec valid_text?(binary()) :: boolean()
  defp valid_text?(value),
    do: String.valid?(value) and not Regex.match?(~r/[\x00-\x1f\x7f]/, value)

  @spec valid_source?(term()) :: boolean()
  defp valid_source?({:env, name}) do
    is_binary(name) and name != "" and String.valid?(name) and
      not String.contains?(name, ["=", <<0>>])
  end

  defp valid_source?({:resolver, module, id}) when is_atom(module) and is_binary(id) and id != "",
    do: Code.ensure_loaded?(module) and function_exported?(module, :fetch_password, 1)

  defp valid_source?(_), do: false

  @doc false
  @spec strict_host?(binary()) :: boolean()
  def strict_host?(host), do: match?({:ok, _}, normalize_host(host))

  # RFC 5954 §§4.1–4.2. Preserve the address family and compare numeric
  # hosts by value. SIP IPv6 references do not carry a local zone ID.
  @doc false
  @spec normalize_host(binary()) :: {:ok, service_host()} | :error
  def normalize_host(host) when byte_size(host) in 1..254 do
    with false <- String.contains?(host, "%"),
         {:ok, ip} <- :inet.parse_strict_address(:binary.bin_to_list(host)) do
      {:ok, ip}
    else
      true -> :error
      {:error, _reason} -> dns_host(host)
    end
  end

  def normalize_host(_host), do: :error

  # RFC 3261 §25.1 permits one final dot and requires an alphabetic
  # initial in the last label. Invalid dotted numbers cannot become DNS names.
  @spec dns_host(binary()) :: {:ok, binary()} | :error
  defp dns_host(host) do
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

  # RFC 3261 §19.1.4 keeps the omitted port distinct from an explicit
  # default. Both startup deduplication and challenge scoping use this key.
  @doc false
  @spec service_key(:sip | :sips, {:ok, service_host()} | :error, nil | 1..65_535) ::
          service_key() | nil
  def service_key(_scheme, :error, _port), do: nil
  def service_key(scheme, {:ok, host}, nil), do: {scheme, host, :default}
  def service_key(scheme, {:ok, host}, port), do: {scheme, host, port}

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
        Sipper.Address.raw_route?(service) and strict_host?(host)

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
