defmodule Sipper.Auth do
  @moduledoc """
  SIP Digest challenge handling for the client role.

  Origin and proxy credentials are separate. A challenge selects a credential
  for its realm, a supported algorithm and a qop. Retries are bounded and keep
  the Call-ID and dialog identity while advancing CSeq and using a new branch.
  """

  alias Sipper.{Digest, Message}

  @max_retries 3
  @preference ["SHA-512-256", "SHA-256", "MD5"]

  @doc "Returns all challenges for a response status scope."
  @spec challenges(Sipper.Message.t(), :origin | :proxy) :: [Sipper.Digest.t()]
  def challenges(%Message{} = response, scope) when scope in [:origin, :proxy] do
    headers =
      case scope do
        :origin -> Message.get_all(response, "WWW-Authenticate")
        :proxy -> Message.get_all(response, "Proxy-Authenticate")
      end

    Digest.parse_challenges(headers)
  end

  @doc "Returns the scope for a 401 or 407 response."
  @spec scope(integer()) :: :origin | :proxy | nil
  def scope(401), do: :origin
  def scope(407), do: :proxy
  def scope(_status), do: nil

  @doc "Selects the strongest supported challenge with a matching credential."
  @spec select([Sipper.Digest.t()], term(), :origin | :proxy | nil) ::
          {:ok, Sipper.Digest.t()} | {:error, atom()}
  def select(challenges, credentials, scope \\ nil) do
    credentials = filter_scope(credentials, scope)

    Enum.find_value(@preference, {:error, :no_supported_challenge}, fn algorithm ->
      select_for_algorithm(challenges, credentials, algorithm)
    end)
  end

  @spec filter_scope(term(), term()) :: term()
  defp filter_scope(credentials, nil), do: credentials

  defp filter_scope(credentials, scope) do
    credentials
    |> credential_list()
    |> Enum.filter(fn credential -> Map.get(credential, :scope) in [nil, scope] end)
  end

  @spec credentials_for(term(), term(), term()) :: term()
  defp credentials_for(credentials, scope, realm) do
    credentials
    |> credential_list()
    |> Enum.filter(fn credential ->
      Map.get(credential, :scope) in [nil, scope] and Map.get(credential, :realm) in [nil, realm]
    end)
  end

  @spec credential_list(term()) :: term()
  defp credential_list(credentials) when is_map(credentials), do: [credentials]

  defp credential_list(credentials) when is_list(credentials) do
    if Keyword.keyword?(credentials),
      do: [Map.new(credentials)],
      else: Enum.map(credentials, &Map.new/1)
  end

  defp credential_list(_credentials), do: []

  @spec select_for_algorithm(term(), term(), term()) :: term()
  defp select_for_algorithm(challenges, credentials, algorithm) do
    Enum.find_value(challenges, fn challenge ->
      if algorithm_matches?(challenge.algorithm, algorithm) and
           supports?(challenge, credentials) do
        {:ok, challenge}
      end
    end)
  end

  @spec supports?(term(), term()) :: term()
  defp supports?(challenge, credentials) do
    case Digest.authorization(challenge, credentials, "OPTIONS", "sip:placeholder") do
      "Digest " <> _ -> true
      {:error, _} -> false
    end
  end

  @spec algorithm_matches?(term(), term()) :: term()
  defp algorithm_matches?(nil, "MD5"), do: true

  defp algorithm_matches?(algorithm, expected) do
    normalize(algorithm) == expected
  end

  @spec normalize(term()) :: term()
  defp normalize(algorithm) do
    case String.downcase(algorithm) do
      "md5" -> "MD5"
      "md5-sess" -> "MD5"
      "sha-256" -> "SHA-256"
      "sha-256-sess" -> "SHA-256"
      "sha-512-256" -> "SHA-512-256"
      "sha-512-256-sess" -> "SHA-512-256"
      other -> other
    end
  end

  @doc """
  Builds the authenticated retry for a 401 or 407 response.

  Options: `:branch`, `:body`, `:counts` (nonce-count map), `:cnonce`.
  Returns `{:ok, request, counts, meta}` or `{:error, reason}`.
  """
  @spec retry_request(Sipper.Message.t(), Sipper.Message.t(), term(), keyword()) ::
          {:ok, Sipper.Message.t(), map(), map()} | {:error, term()}
  def retry_request(
        %Message{} = request,
        %Message{status: status} = response,
        credentials,
        opts \\ []
      ) do
    with scope when not is_nil(scope) <- scope(status),
         {:ok, challenge} <- select(challenges(response, scope), credentials, scope),
         scoped_credentials = credentials_for(credentials, scope, challenge.realm),
         true <- scoped_credentials != [] do
      counts = opts[:counts] || %{}
      key = {scope, challenge.realm, challenge.nonce}
      cnonce = opts[:cnonce] || :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
      body = opts[:body] || request.body

      with {:ok, nc} <- Digest.next_nonce_count(Map.get(counts, key, 0)),
           counts <- bound_counts(counts, key),
           "Digest " <> _ = value <-
             Digest.authorization(
               challenge,
               scoped_credentials,
               request.method,
               request.request_uri,
               cnonce: cnonce,
               nc: nc,
               body: body
             ) do
        new_request =
          request
          |> increment_cseq()
          |> replace_via_branch(opts[:branch])
          |> put_auth_header(scope, value)

        meta = %{scope: scope, challenge: challenge, nc: nc, cnonce: cnonce, key: key}
        {:ok, new_request, Map.put(counts, key, nc), meta}
      end
    else
      {:error, reason} -> {:error, reason}
      nil -> {:error, :no_challenge}
    end
  end

  @spec bound_counts(map(), {atom(), binary(), binary()}) :: map()
  defp bound_counts(counts, key) do
    if Map.has_key?(counts, key) do
      counts
    else
      excess = max(map_size(counts) - 63, 0)
      Map.drop(counts, Enum.take(Map.keys(counts), excess))
    end
  end

  @spec increment_cseq(term()) :: term()
  defp increment_cseq(%Message{} = request) do
    case Message.cseq(request) do
      {number, method} -> Message.put(request, "CSeq", "#{number + 1} #{method}")
      nil -> request
    end
  end

  @spec replace_via_branch(term(), term()) :: term()
  defp replace_via_branch(request, nil), do: request

  defp replace_via_branch(request, branch) do
    case Message.get(request, "Via") do
      nil ->
        request

      via ->
        [main | params] = Message.split_unquoted(via, ?;)

        {params, replaced?} = Enum.map_reduce(params, false, &replace_branch(&1, &2, branch))

        params = if replaced?, do: params, else: params ++ ["branch=" <> branch]
        Message.put(request, "Via", Enum.join([main | params], ";"))
    end
  end

  @spec replace_branch(term(), term(), term()) :: term()
  defp replace_branch(param, replaced?, branch) do
    if branch_parameter?(param), do: {"branch=" <> branch, true}, else: {param, replaced?}
  end

  @spec branch_parameter?(term()) :: term()
  defp branch_parameter?(param) do
    param
    |> String.split("=", parts: 2)
    |> hd()
    |> String.trim()
    |> String.downcase()
    |> Kernel.==("branch")
  end

  @spec put_auth_header(term(), term(), term()) :: term()
  defp put_auth_header(request, :origin, value) do
    Message.put(request, "Authorization", value)
  end

  defp put_auth_header(request, :proxy, value) do
    Message.put(request, "Proxy-Authorization", value)
  end

  @doc "Maximum authenticated retries for one request chain."
  @spec max_retries() :: non_neg_integer()
  def max_retries, do: @max_retries
end
