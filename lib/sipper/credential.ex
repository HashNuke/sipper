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
        true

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
