defmodule Sipper.Auth do
  @moduledoc """
  SIP Digest challenge handling for the client role.

  Origin and proxy credentials are separate. A challenge selects a credential
  for its realm, a supported algorithm and a qop. Retries are bounded and keep
  the Call-ID and dialog identity while advancing CSeq and using a new branch.
  """

  alias Sipper.{Digest, Message}

  @type scope :: :origin | :proxy
  @type credential :: %{
          required(:username) => binary(),
          required(:password) => binary(),
          optional(:realm) => binary() | nil,
          optional(:scope) => scope() | nil
        }
  @type credentials :: credential() | [credential()] | keyword()
  @type managed_profile ::
          :standard
          | :digest_md5_tls
          | :tls_legacy_digest
          | :digest_md5_unencrypted
          | :loopback_lab
  @type profile :: managed_profile() | :raw
  @type counts :: %{{scope(), binary(), binary()} => pos_integer()}

  @max_retries 3
  @preference ["SHA-512-256", "SHA-256", "MD5"]

  @type retry_result :: {:ok, Message.t(), counts(), Digest.t()} | {:error, atom()}

  @doc false
  @spec checked_retry(Message.t(), Message.t(), credentials(), map(), counts(), binary()) ::
          retry_result()
  def checked_retry(request, response, credentials, progress, counts, branch) do
    role = scope(response.status)
    profile = progress.profile

    with {:ok, challenge} <-
           select(permitted(response, role, profile), credentials, role),
         seen = MapSet.member?(progress.rejected, {role, challenge.realm}),
         :retry <- retry_challenge(seen, challenge.stale, progress.attempts),
         {:ok, signed, updated, _meta} <-
           retry_request(request, response, credentials,
             branch: branch,
             profile: profile,
             counts: counts,
             prior: progress.signed,
             body: request.body
           ) do
      {:ok, signed, updated, challenge}
    else
      kind when kind in [:auth_rejected, :retry_exhausted] -> {:error, kind}
      {:error, reason} -> {:error, reason}
    end
  end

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

  # RFC 8760 §2. The managed standard profile accepts only SHA families.
  # The raw API retains its existing interoperability policy.
  @doc false
  @spec algorithm_allowed?(profile(), binary()) :: boolean()
  def algorithm_allowed?(profile, algorithm)
      when profile in [:digest_md5_tls, :tls_legacy_digest, :digest_md5_unencrypted],
      do: algorithm in ["MD5", "SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"]

  def algorithm_allowed?(:standard, algorithm),
    do: algorithm in ["SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"]

  def algorithm_allowed?(profile, _), do: profile in [:loopback_lab, :raw]

  @doc false
  @spec transport_allowed?(profile(), Sipper.Account.transport()) :: boolean()
  def transport_allowed?(:digest_md5_unencrypted, transport), do: transport in [:udp, :tcp]

  def transport_allowed?(profile, transport)
      when profile in [:digest_md5_tls, :tls_legacy_digest], do: transport == :tls

  def transport_allowed?(_, _), do: true

  @doc false
  @spec profile_allowed?(profile(), Sipper.Account.transport(), Sipper.Account.routing()) ::
          boolean()
  def profile_allowed?(profile, transport, :direct), do: transport_allowed?(profile, transport)

  def profile_allowed?(profile, _, _)
      when profile in [:digest_md5_tls, :tls_legacy_digest, :digest_md5_unencrypted], do: false

  def profile_allowed?(_, _, _), do: true

  @doc false
  @spec permitted(Message.t(), scope(), profile()) :: [Digest.t()]
  def permitted(response, scope, profile) do
    Enum.filter(challenges(response, scope), &algorithm_allowed?(profile, &1.algorithm))
  end

  @doc "True when a credential scope may sign a challenge in the given scope."
  @spec scope_allows?(scope() | nil, scope()) :: boolean()
  def scope_allows?(nil, _challenge_scope), do: true
  def scope_allows?(credential_scope, challenge_scope), do: credential_scope == challenge_scope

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

  # Parsed challenges already have validated algorithms and qop. Select
  # metadata in the same preference order before any environment access.
  @doc false
  @spec preferred([Digest.t()], [binary()]) ::
          {:ok, Digest.t()} | {:error, :no_supported_challenge}
  def preferred(challenges, realms) do
    matching = Enum.filter(challenges, &(&1.realm in realms))

    case Enum.find_value(@preference, fn algorithm ->
           Enum.find(matching, &algorithm_matches?(&1.algorithm, algorithm))
         end) do
      nil -> {:error, :no_supported_challenge}
      challenge -> {:ok, challenge}
    end
  end

  @spec filter_scope(credentials(), scope() | nil) :: [credential()]
  defp filter_scope(credentials, nil), do: credential_list(credentials)

  defp filter_scope(credentials, scope) do
    credentials
    |> credential_list()
    |> Enum.filter(fn credential -> scope_allows?(Map.get(credential, :scope), scope) end)
  end

  @spec credentials_for(credentials(), scope(), binary()) :: [credential()]
  defp credentials_for(credentials, scope, realm) do
    credentials
    |> credential_list()
    |> Enum.filter(fn credential ->
      scope_allows?(Map.get(credential, :scope), scope) and
        Map.get(credential, :realm) in [nil, realm]
    end)
  end

  @spec credential_list(term()) :: [credential()]
  defp credential_list(credentials) when is_map(credentials), do: [credentials]

  defp credential_list(credentials) when is_list(credentials) do
    if Keyword.keyword?(credentials),
      do: [Map.new(credentials)],
      else: Enum.map(credentials, &Map.new/1)
  end

  defp credential_list(_credentials), do: []

  @spec select_for_algorithm([Sipper.Digest.t()], credentials(), binary()) ::
          {:ok, Sipper.Digest.t()} | nil
  defp select_for_algorithm(challenges, credentials, algorithm) do
    Enum.find_value(challenges, fn challenge ->
      if algorithm_matches?(challenge.algorithm, algorithm) and
           supports?(challenge, credentials) do
        {:ok, challenge}
      end
    end)
  end

  @spec supports?(Sipper.Digest.t(), credentials()) :: boolean()
  defp supports?(challenge, credentials) do
    case Digest.authorization(challenge, credentials, "OPTIONS", "sip:placeholder") do
      "Digest " <> _ -> true
      {:error, _} -> false
    end
  end

  @spec algorithm_matches?(binary() | nil, binary()) :: boolean()
  defp algorithm_matches?(nil, "MD5"), do: true

  defp algorithm_matches?(algorithm, expected) do
    normalize(algorithm) == expected
  end

  @spec normalize(binary()) :: binary()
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
         {:ok, challenge} <-
           select(permitted(response, scope, opts[:profile] || :raw), credentials, scope),
         scoped_credentials = credentials_for(credentials, scope, challenge.realm),
         true <- scoped_credentials != [] do
      retry_with_challenge(request, credentials, scoped_credentials, scope, challenge, opts)
    else
      {:error, reason} -> {:error, reason}
      nil -> {:error, :no_challenge}
    end
  end

  @spec retry_with_challenge(
          Sipper.Message.t(),
          term(),
          [map()],
          atom(),
          Sipper.Digest.t(),
          keyword()
        ) ::
          {:ok, Sipper.Message.t(), map(), map()} | {:error, term()}
  defp retry_with_challenge(request, credentials, scoped_credentials, scope, challenge, opts) do
    counts = opts[:counts] || %{}
    key = {scope, challenge.realm, challenge.nonce}
    cnonce = opts[:cnonce] || :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
    body = opts[:body] || request.body

    with {:ok, nc} <- Digest.next_nonce_count(Map.get(counts, key, 0)),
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

      counts = Map.put(counts, key, nc)
      prior = opts[:prior] || %{}

      with {:ok, new_request, counts} <-
             resign_prior(new_request, prior, credentials, counts, body, scope) do
        protected =
          [
            key
            | Enum.map(prior, fn {prior_scope, prior_challenge} ->
                {prior_scope, prior_challenge.realm, prior_challenge.nonce}
              end)
          ]
          |> MapSet.new()

        counts = bound_counts(counts, protected)
        meta = %{scope: scope, challenge: challenge, nc: nc, cnonce: cnonce, key: key}
        {:ok, new_request, counts, meta}
      end
    end
  end

  @spec bound_counts(map(), MapSet.t()) :: map()
  defp bound_counts(counts, protected) do
    excess = max(map_size(counts) - 64, 0)

    removable =
      counts
      |> Map.keys()
      |> Enum.reject(&MapSet.member?(protected, &1))

    Map.drop(counts, Enum.take(removable, excess))
  end

  @spec resign_prior(
          Sipper.Message.t(),
          %{scope() => Sipper.Digest.t()},
          credentials(),
          counts(),
          binary(),
          scope()
        ) ::
          {:ok, Sipper.Message.t(), counts()} | {:error, atom()}
  defp resign_prior(request, prior, credentials, counts, body, current_scope) do
    Enum.reduce_while(prior, {:ok, request, counts}, fn entry, {:ok, acc, counts} ->
      case resign_one(entry, acc, counts, credentials, body, current_scope) do
        {:ok, acc, counts} -> {:cont, {:ok, acc, counts}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  @spec resign_one(
          {scope(), Sipper.Digest.t()},
          Sipper.Message.t(),
          counts(),
          term(),
          binary(),
          atom()
        ) ::
          {:ok, Sipper.Message.t(), counts()} | {:error, term()}
  defp resign_one(
         {scope, challenge},
         request,
         counts,
         credentials,
         body,
         current_scope
       ) do
    if scope == current_scope do
      {:ok, request, counts}
    else
      key = {scope, challenge.realm, challenge.nonce}

      with {:ok, nc} <- Digest.next_nonce_count(Map.get(counts, key, 0)),
           scoped = credentials_for(credentials, scope, challenge.realm),
           true <- scoped != [],
           "Digest " <> _ = value <-
             Digest.authorization(challenge, scoped, request.method, request.request_uri,
               cnonce: :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower),
               nc: nc,
               body: body
             ) do
        {:ok, put_auth_header(request, scope, value), Map.put(counts, key, nc)}
      else
        {:error, reason} -> {:error, reason}
        _ -> {:error, :no_credential_for_realm}
      end
    end
  end

  @spec increment_cseq(Sipper.Message.t()) :: Sipper.Message.t()
  defp increment_cseq(%Message{} = request) do
    case Message.cseq(request) do
      {number, method} -> Message.put(request, "CSeq", "#{number + 1} #{method}")
      nil -> request
    end
  end

  @spec replace_via_branch(Sipper.Message.t(), binary() | nil) :: Sipper.Message.t()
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

  @spec replace_branch(binary(), boolean(), binary()) :: {binary(), boolean()}
  defp replace_branch(param, replaced?, branch) do
    if branch_parameter?(param), do: {"branch=" <> branch, true}, else: {param, replaced?}
  end

  @spec branch_parameter?(binary()) :: boolean()
  defp branch_parameter?(param) do
    param
    |> String.split("=", parts: 2)
    |> hd()
    |> String.trim()
    |> String.downcase()
    |> Kernel.==("branch")
  end

  @spec put_auth_header(Sipper.Message.t(), scope(), binary()) :: Sipper.Message.t()
  defp put_auth_header(request, :origin, value) do
    Message.put(request, "Authorization", value)
  end

  defp put_auth_header(request, :proxy, value) do
    Message.put(request, "Proxy-Authorization", value)
  end

  # RFC 3261 §22.1. Only a stale challenge permits another attempt
  # with the same credentials, still within the operation budget.
  @doc false
  @spec retry_challenge(boolean(), boolean(), non_neg_integer()) ::
          :retry | :auth_rejected | :retry_exhausted
  def retry_challenge(true, false, _), do: :auth_rejected

  def retry_challenge(_, _, attempts),
    do: if(retry_allowed?(attempts), do: :retry, else: :retry_exhausted)

  @doc "True while another authenticated retry is within the bounded budget."
  @spec retry_allowed?(non_neg_integer()) :: boolean()
  def retry_allowed?(attempts), do: attempts < 3

  @doc "Maximum authenticated retries for one request chain."
  @spec max_retries() :: non_neg_integer()
  def max_retries, do: @max_retries
end
