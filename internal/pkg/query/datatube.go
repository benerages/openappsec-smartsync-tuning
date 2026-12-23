// Changed in the fork of benerages, see README.md

package query

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"openappsec.io/smartsync-tuning/models"

	"golang.org/x/sync/errgroup"
	"openappsec.io/errors"
	"openappsec.io/log"
)

const (
	confKeyQuery                         = "query"
	confKeyQueryDurationWarningThreshold = confKeyQuery + ".warningThreshold"
	confKeyQueryDB                       = confKeyQuery + ".db"
	confKeyQueryDBHost                   = confKeyQueryDB + ".host"
	confKeyQueryDBPort                   = confKeyQueryDB + ".port"
	confKeyQueryDBUser                   = confKeyQueryDB + ".user"
	confKeyQueryDBSSLMode                = confKeyQueryDB + ".sslmode"
	confKeyQueryDBPass                   = confKeyQueryDB + ".password"
	confKeyQueryTenant                   = confKeyQuery + ".tenant"

	// The logs have no tenant. Agents that are managed locally, and openappsec-ui, store under this one.
	defaultTenant = "d62213d2-7dda-4b14-9003-b0a407809f91"

	maxConnections = 10 // PostgreSQL allows 100 for all its clients
	maxIdleTime    = 5 * time.Minute
	maxRepairs     = 4 // database, table and partition can be missing, and something else can get in between
)

// Field names for smartview queries
const (
	fieldNameSeverity   = "eventseverity"
	fieldNameSource     = "httpsourceid"
	fieldNameURL        = "httpuripath"
	fieldNameParamName  = "matchedparameter"
	fieldNameParamValue = "matchedsample"
	fieldNameAssetName  = "assetname"
)

const defaultQueryDurationWarningThreshold = 5 * time.Minute
const (
	attackTypeUnknown = "General"
	attackTypeDefault = "uncategorized indication"
)

// GenQueries gen queries per sql server
type GenQueries interface {
	GetTotalRequests(tenantID string) string
	GetGeneralStatsQuery(tenantID string) string
	GetElapsedTime(tenantID string) string
	GetSeverityStatsQuery(tenantID string) string
	GetTuneParameterQuery(parameter string, minCount int, tenantID string) string
	GetTuneURLQueryFormat(minCount int, tenantID string) string
	GetExceptionsQuery(tenantID string) string
	GetParamsForCollapsingFormat(tenantID string) string
	GetUrlsForCollapsingFormat(tenantID string) string
	GetNumOfRequests(tenantID string) string
	GenerateLogQuery(data models.TuneEvent, assetName string) string
	Insert(message *models.AgentMessage) (string, []driver.Value, error)
	CreateMissing(err error, message *models.AgentMessage) (stmt string, isDatabase bool, createErr error)
	AlreadyExists(err error) bool
	ParseError(err error) errors.Class
	ScanArray(value driver.Value, arr any) error
}

// Adapter for querying datatube in bigquery
type Adapter struct {
	config      Configuration
	db          *sql.DB
	rootDB      *sql.DB // without the database of the logs, to create that
	genQuery    GenQueries
	tenant      string
	projectID   string
	datasetID   string
	elpisTenant string
	tenantsList []string
	tenantsLock sync.Locker
}

type converter func(columns []string, data []driver.Value) interface{}

// Configuration used to get the configuration of the datatube dataset
type Configuration interface {
	GetString(key string) (string, error)
	IsSet(key string) bool
	GetDuration(key string) (time.Duration, error)
}

// NewAdapter creates an empty new adapter
func NewAdapter(ctx context.Context, c Configuration, g GenQueries, driver driver.Driver) (*Adapter, error) {
	dbHost, err := c.GetString(confKeyQueryDBHost)
	if err != nil {
		return nil, err
	}

	dbPort, err := c.GetString(confKeyQueryDBPort)
	if err != nil {
		return nil, err
	}

	dbUser, err := c.GetString(confKeyQueryDBUser)
	if err != nil {
		return nil, err
	}

	pass, err := c.GetString(confKeyQueryDBPass)
	if err != nil {
		return nil, err
	}

	sslMode, err := c.GetString(confKeyQueryDBSSLMode)
	if err != nil {
		return nil, err
	}

	server := func(database string) string { // the password may contain any character
		dsn := url.URL{Scheme: "postgres", User: url.UserPassword(dbUser, pass), Host: net.JoinHostPort(dbHost, dbPort),
			Path: "/" + database, RawQuery: url.Values{"sslmode": {sslMode}}.Encode()}
		return dsn.String()
	}
	const dbName = "i2datatubeschemasecurityeventlogsv03"
	log.WithContext(ctx).Infof("db name: %s on %s:%s", dbName, dbHost, dbPort)

	tenant := defaultTenant
	if configured, err := c.GetString(confKeyQueryTenant); err == nil && configured != "" {
		tenant = configured
	}

	rootDB := openPool(driver, server(""))
	rootDB.SetMaxOpenConns(1) // it is needed once
	rootDB.SetMaxIdleConns(0)

	return &Adapter{
		config: c, tenantsLock: &sync.Mutex{}, genQuery: g, tenant: tenant,
		db:     openPool(driver, server(dbName)),
		rootDB: rootDB,
	}, nil
}

// connector opens connections for a pool
type connector struct {
	driver driver.Driver
	dsn    string
}

func (c connector) Connect(context.Context) (driver.Conn, error) { return c.driver.Open(c.dsn) }
func (c connector) Driver() driver.Driver                        { return c.driver }

func openPool(d driver.Driver, dsn string) *sql.DB {
	db := sql.OpenDB(connector{driver: d, dsn: dsn})
	db.SetMaxOpenConns(maxConnections)
	db.SetMaxIdleConns(maxConnections)
	db.SetConnMaxIdleTime(maxIdleTime)
	return db
}

// SetTenantsList set tenants list to query - if first entry is All queries all tenants in dataset
func (qa *Adapter) setTenantsList(tenants []string) {
	qa.tenantsLock.Lock()
	qa.tenantsList = tenants
}

// GenerateLogQuery created a log query for smartview
func (qa *Adapter) GenerateLogQuery(data models.TuneEvent, assetName string) string {
	return qa.genQuery.GenerateLogQuery(data, assetName)
}

func convertGroupedDataToGeneralStatsData(columns []string, rawData []driver.Value) interface{} {
	data := models.GeneralStatsData{}
	for i, columnName := range columns {
		switch columnName {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameStartTime:
			data.StartupTime = rawData[i].(int64)
		case models.FieldNameElapsedTime:
			data.ElapsedTime = rawData[i].(int64)
		case models.FieldNameCountAll:
			data.Count = rawData[i].(int64)
		case models.FieldNameCountURLs:
			data.URLsCount = rawData[i].(int64)
		case models.FieldNameCountSources:
			data.SourcesCount = rawData[i].(int64)
		}
	}
	return data
}

type elapsedTimeStatsData struct {
	ElapsedTime  int64
	RequestCount int64
}

func convertGroupedDataToElapsedTimeStatsData(columns []string, rawData []driver.Value) interface{} {
	data := elapsedTimeStatsData{}
	for i, columnName := range columns {
		switch columnName {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameCountAll:
			data.RequestCount = rawData[i].(int64)
		case models.FieldNameStartTime:
			data.ElapsedTime = rawData[i].(int64)
		}
	}
	return data
}

// GeneralLogQuery sends a query on all tables in a dataset looking for general data
func (qa *Adapter) GeneralLogQuery(ctx context.Context, tenantID string) (models.QueryResponse, error) {
	errChan := make(chan error, 3) // the queries end even if nobody waits for them any more
	genStatsCh := make(chan models.QueryResponse, 1)
	elapsedTimesCh := make(chan models.QueryResponse, 1)
	totalRequestsCh := make(chan models.QueryResponse, 1)
	go func() {
		resp, err := qa.queryLogs(ctx, qa.genQuery.GetGeneralStatsQuery(tenantID),
			[]string{models.FieldNameTenantID, models.FieldNameAssetID}, convertGroupedDataToGeneralStatsData)
		if err != nil {
			errChan <- err
			return
		}
		genStatsCh <- resp
	}()
	go func() {

		elapsedTimes, err := qa.queryLogs(ctx, qa.genQuery.GetElapsedTime(tenantID),
			[]string{models.FieldNameTenantID, models.FieldNameAssetID}, convertGroupedDataToElapsedTimeStatsData)
		if err != nil {
			errChan <- err
			return
		}
		elapsedTimesCh <- elapsedTimes
	}()
	go func() {
		totalRequests, err := qa.queryLogs(ctx, qa.genQuery.GetTotalRequests(tenantID),
			[]string{models.FieldNameTenantID, models.FieldNameAssetID}, convertGroupedDataToElapsedTimeStatsData)
		if err != nil {
			errChan <- err
			return
		}
		totalRequestsCh <- totalRequests
	}()

	var resp, elapsedTimes, totalRequests models.QueryResponse
	for i := 0; i < 3; i++ {
		select {
		case err := <-errChan:
			return models.QueryResponse{}, err
		case resp = <-genStatsCh:
		case elapsedTimes = <-elapsedTimesCh:
		case totalRequests = <-totalRequestsCh:
		}
	}

	runtime.Gosched()

	for tenant, tenantData := range resp {
		for asset, assetData := range tenantData {
			for i, data := range assetData {
				stats := data.(models.GeneralStatsData)
				if _, ok := elapsedTimes[tenant][asset]; ok {
					stats.StartupTime = elapsedTimes[tenant][asset][i].(elapsedTimeStatsData).ElapsedTime
					stats.TotalRequests = totalRequests[tenant][asset][i].(elapsedTimeStatsData).RequestCount
				} else {
					stats.StartupTime = time.Now().Add(time.Duration(-stats.ElapsedTime) * time.Hour).Unix()
					stats.TotalRequests = stats.Count
				}
				resp[tenant][asset][i] = stats
				runtime.Gosched()
			}
		}
	}
	for tenant, tenantData := range elapsedTimes {
		for asset, assetData := range tenantData {
			for _, data := range assetData {
				if _, ok := resp[tenant][asset]; !ok {
					elapsedData := data.(elapsedTimeStatsData)
					if _, exists := resp[tenant]; !exists {
						resp[tenant] = models.TenantResponse{}
					}
					if _, exists := resp[tenant][asset]; !exists {
						resp[tenant][asset] = models.GroupedResponse{}
					}
					resp[tenant][asset] = append(resp[tenant][asset],
						models.GeneralStatsData{StartupTime: elapsedData.ElapsedTime,
							TotalRequests: totalRequests[tenant][asset][0].(elapsedTimeStatsData).RequestCount})
					runtime.Gosched()
				}
			}
		}
	}
	return resp, nil
}

func convertGroupedDataToSeverityStatsData(columns []string, rawData []driver.Value) interface{} {
	data := models.SeverityStatsData{}
	for i, columnName := range columns {
		switch columnName {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameCountAll:
			data.TotalRequests = rawData[i].(int64)
		case models.FieldNameCountCritical:
			data.CriticalSeverityRequests = rawData[i].(int64)
		case models.FieldNameCountHigh:
			data.HighSeverityRequests = rawData[i].(int64)
		}
	}
	return data
}

// SeverityLogQuery sends a query on all tables in a dataset looking for data grouped by severity
func (qa *Adapter) SeverityLogQuery(ctx context.Context, tableName string) (models.QueryResponse, error) {
	return qa.queryLogs(ctx, qa.genQuery.GetSeverityStatsQuery(tableName),
		[]string{models.FieldNameTenantID, models.FieldNameAssetID}, convertGroupedDataToSeverityStatsData)
}

func mergeResponse(orig, new models.QueryResponse) models.QueryResponse {
	for tenantID, assetCtx := range new {
		_, exists := orig[tenantID]
		if !exists {
			orig[tenantID] = models.TenantResponse{}
		}
		for assetID, assetData := range assetCtx {
			_, exists = orig[tenantID][assetID]
			if !exists {
				orig[tenantID][assetID] = models.GroupedResponse{}
			}

			orig[tenantID][assetID] = append(orig[tenantID][assetID], assetData...)
		}
	}
	return orig
}

// GetNumOfRequests gets the number of requests for a specific dataset
func (qa *Adapter) GetNumOfRequests(ctx context.Context, tenantID string) (int64, error) {
	queryStr := qa.genQuery.GetNumOfRequests(tenantID)

	_, rows, err := qa.runQuery(ctx, queryStr)
	if err != nil {
		return 0, errors.Wrap(err, "failed to query")
	}
	if len(rows) == 0 || rows[0][1] == nil { // the tenant and the number
		return 0, errors.Errorf("no data found for dataset %v", tenantID).SetClass(errors.ClassNotFound)
	}
	return rows[0][1].(int64), nil
}

// TuneLogQuery sends a query on all tables in a dataset looking for tuning data
func (qa *Adapter) TuneLogQuery(ctx context.Context, tenantID string) (models.QueryResponse, error) {
	log.WithContext(ctx).Info("run tuning queries")
	fields := []string{fieldNameURL, fieldNameSource, fieldNameParamName, fieldNameParamValue}
	response := models.QueryResponse{}
	numOfQueries := len(fields) + 1
	qResponseChan := make(chan models.QueryResponse, numOfQueries)
	errG, ctx := errgroup.WithContext(ctx)
	for _, fieldName := range fields {
		// avoids race
		fieldNameCopy := fieldName
		errG.Go(func() error {
			qResponse, err := qa.queryLogs(
				ctx, qa.genQuery.GetTuneParameterQuery(fieldNameCopy, 3, tenantID),
				[]string{models.FieldNameTenantID, models.FieldNameAssetID}, qa.convertGroupedDataToTuningData)

			if err != nil {
				return errors.Wrapf(err, "failed to query tuning info for field: %v", fieldName)
			}
			qResponseChan <- qResponse
			return nil
		})
	}
	errG.Go(func() error {
		qResponse, err := qa.queryLogs(
			ctx, qa.genQuery.GetTuneURLQueryFormat(3, tenantID),
			[]string{models.FieldNameTenantID, models.FieldNameAssetID}, qa.convertGroupedDataToTuningData)

		if err != nil {
			return errors.Wrapf(err, "failed to query url tuning info")
		}
		qResponseChan <- qResponse
		return nil
	})

	if err := errG.Wait(); err != nil {
		return models.QueryResponse{}, err
	}

	close(qResponseChan)
	for qResponse := range qResponseChan {
		response = mergeResponse(response, qResponse)
	}

	return response, nil
}

func (qa *Adapter) convertGroupedDataToTuningData(columns []string, rawData []driver.Value) interface{} {
	data := models.TuningQueryData{AttackTypes: []string{}, LogIDs: []int64{}}
	for i, name := range columns {
		switch name {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameAssetName:
			data.AssetName = fmt.Sprint(rawData[i])
		case models.FieldNameSeverity:
			data.Severity = fmt.Sprint(rawData[i])
		case models.FieldNameCountAll:
			data.Count = rawData[i].(int64)
		case models.FieldNameCountURLs:
			data.URLsCount = rawData[i].(int64)
		case models.FieldNameCountSources:
			data.SourcesCount = rawData[i].(int64)
		case models.FieldNameCountParameters:
			data.ParametersCount = rawData[i].(int64)
		case models.FieldNameAttackTypes:
			var types []string
			if err := qa.genQuery.ScanArray(rawData[i], &types); err != nil {
				log.Error(err)
				continue
			}
			attackTypes := unionAttackTypes(types)
			if len(attackTypes) == 0 {
				data.AttackTypes = []string{attackTypeDefault}
			} else {
				data.AttackTypes = attackTypes
			}
		case models.FieldNameLogIDs:
			err := qa.genQuery.ScanArray(rawData[i], &data.LogIDs)
			if err != nil {
				log.Errorf("failed to scan array: %s, err: %v", rawData[i], err)
			}
		default:
			data.ExtraFieldName = models.NormalizeEventType(name) // PostgreSQL returns the names in lowercase
			data.ExtraFieldValue = fmt.Sprint(rawData[i])
		}
	}
	return data
}

func unionAttackTypes(types []string) []string {
	attackTypesSet := make(map[string]struct{})
	for _, attackTypesStr := range types {
		splitAttackTypes := strings.Split(attackTypesStr, ", ")
		for _, attackType := range splitAttackTypes {
			if attackType == attackTypeUnknown {
				continue
			}
			attackTypesSet[attackType] = struct{}{}
		}
	}
	attackTypes := make([]string, 0)
	for t := range attackTypesSet {
		attackTypes = append(attackTypes, t)
	}
	return attackTypes
}

// runQuery returns the names of the columns and all rows
func (qa *Adapter) runQuery(ctx context.Context, q string) ([]string, [][]driver.Value, error) {
	log.WithContext(ctx).Infof("run query: %v", q)

	warningThreshold, err := qa.config.GetDuration(confKeyQueryDurationWarningThreshold)
	if err != nil {
		warningThreshold = defaultQueryDurationWarningThreshold
		log.WithContext(ctx).Warnf(
			"failed to get query warning duration threshold, err: %v. using default %v", err,
			defaultQueryDurationWarningThreshold,
		)
	}

	start := time.Now()
	rows, err := qa.db.QueryContext(ctx, q)
	if err != nil {
		log.WithContext(ctx).Warnf("got error reading query: %v", err)
		if qa.genQuery.ParseError(err) == errors.ClassNotFound {
			return nil, nil, errors.Wrapf(err, "not found").SetClass(errors.ClassNotFound)
		}
		return nil, nil, errors.Wrapf(err, "failed to read query job: %v", q)
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed to get the columns of the response")
	}
	var result [][]driver.Value
	for rows.Next() {
		values := make([]interface{}, len(columns)) // Scan takes NULL only for interface{}, not for driver.Value
		targets := make([]interface{}, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, nil, errors.Wrap(err, "failed to read a row of the response")
		}
		row := make([]driver.Value, len(columns))
		for i, value := range values {
			row[i] = value
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, errors.Wrap(err, "failed to fetch row in query response")
	}

	if elapsed := time.Since(start); elapsed > warningThreshold {
		log.WithContext(ctx).Warnf("query %v took %v (over the %v threshold)", q, elapsed, warningThreshold)
	}
	return columns, result, nil
}

// GetTuningLogs return the logs based on the tuning event
func (qa *Adapter) GetTuningLogs(ctx context.Context, asset string, event models.TuneEvent) (models.Logs, error) {
	log.WithContext(ctx).Debugf("get logs for asset: %v, event: %v", asset, event)
	query := qa.genQuery.GenerateLogQuery(event, asset)
	return qa.queryLogsRaw(ctx, query)
}

func (qa *Adapter) queryLogsRaw(ctx context.Context, q string) (models.Logs, error) {
	result := models.Logs{}
	columns, rows, err := qa.runQuery(ctx, q)
	if err != nil {
		return result, err
	}
	if len(rows) == 0 {
		log.WithContext(ctx).Infof("got empty response for query: %v", q)
		return result, nil
	}

	result.ColumnNames = columns
	result.Rows = [][]string{}
	for _, row := range rows {
		rowStr := make([]string, len(columns))
		for i := range row {
			rowStr[i] = fmt.Sprint(row[i])
		}
		result.Rows = append(result.Rows, rowStr)
	}
	return result, nil
}

func (qa *Adapter) queryLogs(
	ctx context.Context, q string, orderedColumns []string, conv converter) (models.QueryResponse, error) {

	result := models.QueryResponse{}
	columns, rows, err := qa.runQuery(ctx, q)
	if err != nil {
		return result, err
	}
	if len(rows) == 0 {
		log.WithContext(ctx).Infof("got empty response for query: %v", q)
		return result, nil
	}
	indices := make([]int, len(orderedColumns), len(orderedColumns))
	for i := range indices {
		indices[i] = -1
	}

	for i, columnName := range orderedColumns {
		for schemaColumnIdx, name := range columns {
			if name == columnName {
				indices[i] = schemaColumnIdx
			}
		}
	}

	for i, schemaColumnIdx := range indices {
		if schemaColumnIdx == -1 {
			return result, errors.Errorf("missing %s in query", orderedColumns[i])
		}
	}

	for _, row := range rows {
		tenant := fmt.Sprint(row[indices[0]])
		if len(tenant) == 0 {
			tenant = qa.tenant
		}
		var groupedByColumn string
		if len(indices) > 2 {
			exceptionAssetHashCombine := fnv.New32a()
			for _, schemaColumnIdx := range indices[1:] {
				_, err := exceptionAssetHashCombine.Write([]byte(fmt.Sprint(row[schemaColumnIdx])))
				if err != nil {
					log.WithContext(ctx).Warnf(
						"Failed to write hash combination. Got error: %v", err)
				}
			}
			groupedByColumn = fmt.Sprint(exceptionAssetHashCombine.Sum32())
		} else {
			groupedByColumn = fmt.Sprint(row[indices[1]])
		}
		groupedData := conv(columns, row)

		log.WithContext(ctx).Debugf("insert response: %+v", groupedData)

		_, exists := result[tenant]
		if !exists {
			result[tenant] = models.TenantResponse{}
		}
		_, exists = result[tenant][groupedByColumn]
		if !exists {
			result[tenant][groupedByColumn] = models.GroupedResponse{}
		}
		result[tenant][groupedByColumn] = append(result[tenant][groupedByColumn], groupedData)
	}
	return result, nil
}

// queryAllLogs sends a query on all tables in a dataset
func (qa *Adapter) queryAllLogs(ctx context.Context, queryFormat func(string) string,
	conv converter) (models.QueryResponse, error) {
	tenantsList := qa.tenantsList
	qa.tenantsLock.Unlock()
	if len(tenantsList) == 0 {
		return models.QueryResponse{}, errors.New("tenants list is not set")
	}
	if tenantsList[0] == "All" {
		q := queryFormat(tenantsList[0])
		return qa.queryLogs(ctx, q, []string{models.FieldNameTenantID, models.FieldNameAssetID}, conv)
	}

	result := models.QueryResponse{}
	for _, tenant := range tenantsList {
		q := queryFormat(tenant)
		res, err := qa.queryLogs(ctx, q, []string{models.FieldNameTenantID, models.FieldNameAssetID}, conv)
		if err != nil {
			return models.QueryResponse{}, errors.Wrapf(err, "failed to query dataset %v", tenant)
		}
		result[tenant] = res[tenant]
	}
	return result, nil
}

func (qa *Adapter) convertGroupedDataToUrls(columns []string, rawData []driver.Value) interface{} {
	data := models.UrlsToCollapse{}
	for i, name := range columns {
		switch name {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameURIs:
			err := qa.genQuery.ScanArray(rawData[i], &data.Urls)
			if err != nil {
				log.Errorf("failed to scan array %v, err: %v", rawData[i], err)
			}
		}
	}
	return data
}

func (qa *Adapter) convertGroupedDataToParams(columns []string, rawData []driver.Value) interface{} {
	data := models.ParamsToCollapse{}
	for i, name := range columns {
		switch name {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			break
		case models.FieldNameParams:
			err := qa.genQuery.ScanArray(rawData[i], &data.Params)
			if err != nil {
				log.Errorf("failed to scan array %v, err: %v", rawData[i], err)
			}
		}
	}
	return data
}

// GetUrlsToCollapse return a list of urls to collapse for each dataset and asset
func (qa *Adapter) GetUrlsToCollapse(ctx context.Context, tenants []string) (models.QueryResponse, error) {
	qa.setTenantsList(tenants)
	return qa.queryAllLogs(ctx, qa.genQuery.GetUrlsForCollapsingFormat, qa.convertGroupedDataToUrls)
}

// GetParamsToCollapse return a list of urls to collapse for each dataset and asset
func (qa *Adapter) GetParamsToCollapse(ctx context.Context, tenants []string) (models.QueryResponse, error) {
	qa.setTenantsList(tenants)
	return qa.queryAllLogs(ctx, qa.genQuery.GetParamsForCollapsingFormat, qa.convertGroupedDataToParams)
}

func convertGroupedDataToExceptionData(columns []string, rawData []driver.Value) interface{} {
	data := models.ExceptionsData{}
	for i, name := range columns {
		switch name {
		case models.FieldNameTenantID:
			break
		case models.FieldNameAssetID:
			data.AssetID = fmt.Sprint(rawData[i])
		case models.FieldNameExceptionID:
			data.ExceptionID = fmt.Sprint(rawData[i])
		case models.FieldNameLastHitEvent:
			data.LastHitEvent = fmt.Sprint(rawData[i])
		case models.FieldNameHitCountPerAsset:
			data.HitCountPerAsset = rawData[i].(int64)
		case models.FieldNameHitCountPerException:
			data.HitCountPerException = rawData[i].(int64)
		}
	}
	return data
}

// ExceptionsLogQuery returns query response model of exceptions data
func (qa *Adapter) ExceptionsLogQuery(ctx context.Context, tenantID string) (models.QueryResponse, error) {
	return qa.queryLogs(ctx, qa.genQuery.GetExceptionsQuery(tenantID),
		[]string{models.FieldNameTenantID, models.FieldNameAssetID, models.FieldNameExceptionID},
		convertGroupedDataToExceptionData)
}

// InsertLog insert log to log repository. What is missing is created first: the partition of the day, the table, the database.
func (qa *Adapter) InsertLog(ctx context.Context, message *models.AgentMessage) error {
	insert, args, err := qa.genQuery.Insert(message)
	if err != nil {
		return errors.Wrap(err, "failed to generate insert statement")
	}
	values := make([]interface{}, len(args))
	for i, arg := range args {
		values[i] = arg
	}
	log.WithContext(ctx).Debugf("insert statement: %v", insert)
	for repairs := 0; ; repairs++ {
		_, err = qa.db.ExecContext(ctx, insert, values...)
		if err == nil {
			return nil
		}
		if repairs == maxRepairs {
			return errors.Wrap(err, "failed to insert log")
		}
		log.WithContext(ctx).Infof("encounter error: %v on insertion attempt", err)
		if createErr := qa.createMissing(ctx, err, message); createErr != nil {
			return errors.Wrapf(createErr, "failed to insert log: %v", err)
		}
	}
}

// createMissing creates what a statement did not find. It is no error if another log was faster.
func (qa *Adapter) createMissing(ctx context.Context, cause error, message *models.AgentMessage) error {
	stmt, isDatabase, err := qa.genQuery.CreateMissing(cause, message)
	if err != nil {
		return err
	}
	db := qa.db
	if isDatabase {
		db = qa.rootDB
	}
	log.WithContext(ctx).Infof("run stmt: %v", stmt)
	_, err = db.ExecContext(ctx, stmt)
	if err != nil && !qa.genQuery.AlreadyExists(err) {
		// the partition cannot be created before the table: the next attempt finds that out
		return errors.Wrapf(err, "failed to run: %v", stmt)
	}
	return nil
}
